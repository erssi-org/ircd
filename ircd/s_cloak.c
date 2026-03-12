/************************************************************************
 *   IRC - Internet Relay Chat, ircd/s_cloak.c
 *   Copyright (C) 2026 IRCnet.com team
 *
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 1, or (at your option)
 *   any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, write to the Free Software
 *   Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
 */

#include "os.h"
#include "s_defines.h"
#define S_CLOAK_C
#include "s_externs.h"
#undef S_CLOAK_C

#ifdef SERVER_CLOAK

#include "sha256.h"

#define CLOAK_HEXLEN     12
#define CLOAK_HASHSIZE   4096

typedef struct CloakEntry {
	struct CloakEntry *next;
	char    hex[CLOAK_HEXLEN + 1];
	char    ident[USERLEN + 1];
	char    real_ip[HOSTLEN + 1];
	time_t  timestamp;
} aCloakEntry;

static aCloakEntry *cloak_table[CLOAK_HASHSIZE];
static int cloak_count = 0;

static unsigned char ula_prefix[6];

static unsigned int cloak_hash(const char *key, size_t len)
{
	unsigned int h = 5381;
	size_t i;

	for (i = 0; i < len; i++)
		h = ((h << 5) + h) ^ (unsigned char)key[i];
	return h % CLOAK_HASHSIZE;
}

static int parse_ula_prefix(const char *range)
{
	char buf[64];
	char *slash;
	struct IN_ADDR addr;

	strncpyzt(buf, range, sizeof(buf));
	slash = strchr(buf, '/');
	if (!slash)
		return -1;
	*slash = '\0';

	if (inetpton(AF_INET6, buf, (void *)addr.s6_addr) != 1)
		return -1;

	memcpy(ula_prefix, addr.s6_addr, 6);
	return 0;
}

static void build_cloak_ip(const char *hex, struct IN_ADDR *out)
{
	unsigned char hostbytes[6];
	int i;

	for (i = 0; i < 6; i++)
	{
		unsigned int val;
		sscanf(&hex[i * 2], "%2x", &val);
		hostbytes[i] = (unsigned char)val;
	}

	memset(out->s6_addr, 0, 16);
	memcpy(out->s6_addr, ula_prefix, 6);
	memcpy(&out->s6_addr[10], hostbytes, 6);
}

int cloak_init(void)
{
	FILE *fp;
	char line[256];

	if (!strcmp(CLOAK_SECRET, "change_me"))
	{
		fprintf(stderr,
			"FATAL: CLOAK_SECRET is set to \"change_me\". "
			"Please set a proper secret in config.h.\n");
		return -1;
	}

	if (parse_ula_prefix(CLOAK_ULA_RANGE) != 0)
	{
		fprintf(stderr,
			"FATAL: Cannot parse CLOAK_ULA_RANGE \"%s\". "
			"Must be a valid IPv6 /48.\n", CLOAK_ULA_RANGE);
		return -1;
	}

	memset(cloak_table, 0, sizeof(cloak_table));
	cloak_count = 0;

	fp = fopen(CLOAKDB_PATH, "r");
	if (fp == NULL)
		return 0;

	while (fgets(line, sizeof(line), fp))
	{
		char hex[CLOAK_HEXLEN + 1];
		char ident[USERLEN + 1];
		char real_ip[HOSTLEN + 1];
		time_t ts;
		char *p1, *p2, *p3, *p4;
		aCloakEntry *entry;
		unsigned char hmac_input[USERLEN + 1 + HOSTLEN + 1];
		size_t input_len;
		unsigned int h;

		p1 = strchr(line, '\n');
		if (p1) *p1 = '\0';
		p1 = strchr(line, '\r');
		if (p1) *p1 = '\0';

		p1 = line;
		p2 = strchr(p1, '|');
		if (!p2) continue;
		*p2++ = '\0';
		strncpyzt(hex, p1, sizeof(hex));

		p3 = strchr(p2, '|');
		if (!p3) continue;
		*p3++ = '\0';
		strncpyzt(ident, p2, sizeof(ident));

		p4 = strchr(p3, '|');
		if (!p4) continue;
		*p4++ = '\0';
		strncpyzt(real_ip, p3, sizeof(real_ip));

		ts = (time_t)atol(p4);

#if CLOAK_ENTRY_TTL > 0
		if (ts + CLOAK_ENTRY_TTL < time(NULL))
			continue;
#endif

		if (*ident)
		{
			memcpy(hmac_input, ident, strlen(ident));
			hmac_input[strlen(ident)] = '\0';
			memcpy(hmac_input + strlen(ident) + 1,
				   real_ip, strlen(real_ip));
			input_len = strlen(ident) + 1 + strlen(real_ip);
		}
		else
		{
			memcpy(hmac_input, real_ip, strlen(real_ip));
			input_len = strlen(real_ip);
		}

		h = cloak_hash((char *)hmac_input, input_len);

		entry = (aCloakEntry *)MyMalloc(sizeof(aCloakEntry));
		strncpyzt(entry->hex, hex, sizeof(entry->hex));
		strncpyzt(entry->ident, ident, sizeof(entry->ident));
		strncpyzt(entry->real_ip, real_ip, sizeof(entry->real_ip));
		entry->timestamp = ts;
		entry->next = cloak_table[h];
		cloak_table[h] = entry;
		cloak_count++;
	}

	if (ferror(fp))
		sendto_flag(SCH_ERROR, "Error reading cloak database %s: %s",
					CLOAKDB_PATH, strerror(errno));
	fclose(fp);
	sendto_flag(SCH_NOTICE, "Loaded %d cloak mappings from %s",
				cloak_count, CLOAKDB_PATH);
	return 0;
}

int cloak_generate(aClient *cptr)
{
	unsigned char hmac_input[USERLEN + 1 + HOSTLEN + 1];
	size_t input_len;
	unsigned char digest[32];
	char hex[CLOAK_HEXLEN + 1];
	char hostname[HOSTLEN + 1];
	char real_ip[HOSTLEN + 1];
	unsigned int h;
	aCloakEntry *entry;
	int i;
	static const char hexchars[] = "0123456789abcdef";

	inetntop(AF_INET6, (char *)&cptr->ip,
			 real_ip, sizeof(real_ip));

	if (cptr->flags & FLAGS_GOTID)
	{
		size_t ilen = strlen(cptr->username);
		memcpy(hmac_input, cptr->username, ilen);
		hmac_input[ilen] = '\0';
		memcpy(hmac_input + ilen + 1, real_ip, strlen(real_ip));
		input_len = ilen + 1 + strlen(real_ip);
	}
	else
	{
		memcpy(hmac_input, real_ip, strlen(real_ip));
		input_len = strlen(real_ip);
	}

	h = cloak_hash((char *)hmac_input, input_len);
	for (entry = cloak_table[h]; entry; entry = entry->next)
	{
		int match = 0;

		if (cptr->flags & FLAGS_GOTID)
			match = !strcmp(entry->ident, cptr->username) &&
					!strcmp(entry->real_ip, real_ip);
		else
			match = entry->ident[0] == '\0' &&
					!strcmp(entry->real_ip, real_ip);

		if (match)
		{
			entry->timestamp = timeofday;
			strncpyzt(hex, entry->hex, sizeof(hex));
			goto apply;
		}
	}

	hmac_sha256((unsigned char *)CLOAK_SECRET, strlen(CLOAK_SECRET),
				hmac_input, input_len, digest);

	for (i = 0; i < 6; i++)
	{
		hex[i * 2]     = hexchars[(digest[i] >> 4) & 0x0f];
		hex[i * 2 + 1] = hexchars[digest[i] & 0x0f];
	}
	hex[CLOAK_HEXLEN] = '\0';

	entry = (aCloakEntry *)MyMalloc(sizeof(aCloakEntry));
	strncpyzt(entry->hex, hex, sizeof(entry->hex));
	if (cptr->flags & FLAGS_GOTID)
		strncpyzt(entry->ident, cptr->username, sizeof(entry->ident));
	else
		entry->ident[0] = '\0';
	strncpyzt(entry->real_ip, real_ip, sizeof(entry->real_ip));
	entry->timestamp = timeofday;
	entry->next = cloak_table[h];
	cloak_table[h] = entry;
	cloak_count++;

apply:
	snprintf(hostname, sizeof(hostname), "%s.%s", hex, CLOAK_SUFFIX);
	build_cloak_ip(hex, &cptr->cloak_ip);
	if (cptr->cloak_tmp)
		MyFree(cptr->cloak_tmp);
	cptr->cloak_tmp = mystrdup(hostname);

	return 0;
}

void cloak_save(void)
{
	FILE *fp;
	char tmppath[256];
	int i, count = 0;
	aCloakEntry *entry;

	snprintf(tmppath, sizeof(tmppath), "%s.tmp", CLOAKDB_PATH);

	fp = fopen(tmppath, "w");
	if (fp == NULL)
	{
		sendto_flag(SCH_ERROR, "Cannot write cloak database %s: %s",
					tmppath, strerror(errno));
		return;
	}
	fchmod(fileno(fp), 0600);

	for (i = 0; i < CLOAK_HASHSIZE; i++)
	{
		for (entry = cloak_table[i]; entry; entry = entry->next)
		{
#if CLOAK_ENTRY_TTL > 0
			if (entry->timestamp + CLOAK_ENTRY_TTL < timeofday)
				continue;
#endif
			fprintf(fp, "%s|%s|%s|%ld\n",
					entry->hex, entry->ident,
					entry->real_ip, (long)entry->timestamp);
			count++;
		}
	}

	if (ferror(fp))
	{
		sendto_flag(SCH_ERROR, "Error writing cloak database %s: %s",
					tmppath, strerror(errno));
		fclose(fp);
		unlink(tmppath);
		return;
	}
	fclose(fp);

	if (rename(tmppath, CLOAKDB_PATH) != 0)
	{
		sendto_flag(SCH_ERROR, "Cannot rename %s to %s: %s",
					tmppath, CLOAKDB_PATH, strerror(errno));
		return;
	}

	sendto_flag(SCH_NOTICE, "Saved %d cloak mappings to %s",
				count, CLOAKDB_PATH);
}

void cloak_shutdown(void)
{
	int i;
	aCloakEntry *entry, *next;

	cloak_save();

	for (i = 0; i < CLOAK_HASHSIZE; i++)
	{
		for (entry = cloak_table[i]; entry; entry = next)
		{
			next = entry->next;
			MyFree(entry);
		}
		cloak_table[i] = NULL;
	}
	cloak_count = 0;
}

#endif /* SERVER_CLOAK */
