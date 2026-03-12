# Server-Side Cloaking

Server-side cloaking assigns a deterministic cloaked hostname and IPv6 address to every non-SASL user. The cloak is derived from the user's ident and IP address using HMAC-SHA256, so the same user always gets the same cloak.

SASL cloaking always takes priority. If a user authenticates via SASL and the service provides cloak data, the SASL cloak is used. Server-side cloaking only applies to users who either do not use SASL or whose SASL service did not provide cloak data.

## Configuration

All configuration is in `config.h` (compile-time). The following defines control server-side cloaking:

    /* Enable server-side cloaking */
    #define SERVER_CLOAK

    /* HMAC-SHA256 secret key. MUST be changed before deployment.
     * ircd will refuse to start if this is "change_me". */
    #define CLOAK_SECRET      "change_me"

    /* Suffix for cloaked hostnames */
    #define CLOAK_SUFFIX      "cloak.irc.al"

    /* ULA /48 range for cloak IPs (must differ from SASL_CLOAK_IP_RANGE) */
    #define CLOAK_ULA_RANGE   "fd43:c988:7fc6::/48"

    /* TTL for cloak mapping entries in seconds (0 = no expiry) */
    #define CLOAK_ENTRY_TTL   (86400 * 365)

The existing `CLOAK_NOTICE` and `CLOAK_WHOISEXTRA` defines (used by SASL cloaking) also apply to server-side cloaked users.

### Important

* `CLOAK_SECRET` must be a strong random string (32+ characters recommended). All servers on the network that share users should use the same secret to produce consistent cloaks.
* `CLOAK_ULA_RANGE` must be a different /48 from `SASL_CLOAK_IP_RANGE`.
* Changing `CLOAK_SECRET` invalidates all existing cloaks. Users will get new hostnames and IPs after a rebuild.

## How It Works

### Cloak Generation

1. The HMAC input is constructed from the user's identity:
   - If ident is available (`FLAGS_GOTID`): `username\0real_ip`
   - If no ident: `real_ip` only
2. HMAC-SHA256 is computed using `CLOAK_SECRET` as the key.
3. The first 6 bytes of the digest are encoded as 12 lowercase hex characters.
4. The cloaked hostname is: `<12hex>.<CLOAK_SUFFIX>` (e.g. `a3f7b2c19d4e.cloak.irc.al`).
5. The cloaked IPv6 address is built from the ULA /48 prefix and the same 12 hex characters:

        CLOAK_ULA_RANGE prefix:  fd43:c988:7fc6                          (bytes 0-5)
        Zero padding:                         :0000:0000                 (bytes 6-9)
        12 hex chars:                                    :a3f7:b2c1:9d4e (bytes 10-15)
        Full address:            fd43:c988:7fc6:0000:0000:a3f7:b2c1:9d4e

The hostname and IPv6 are directly derivable from each other by inspection.

### Integration Point

Cloaking is applied in `attach_Iline()` (`s_conf.c`) during user registration, before I-line matching. The flow is:

    if (HAS_CLOAK_IP && cloak_tmp)
        // SASL cloak path (priority)
    else if (SERVER_CLOAK && !IsSASLAuthed)
        // Server-side cloak: call cloak_generate(), apply cloak
    else
        // Uncloaked path

Once cloaked, all downstream subsystems work automatically because they use `get_client_ip()` and `get_client_addr()`, which return cloaked values.

### What Users See

A non-SASL user connecting to a server with `SERVER_CLOAK` enabled:

    [Server -> User]    :irc1.example NOTICE patrick :Due to an administrative decision, your connection is cloaked.
    [Server -> User]    :irc1.example 001 patrick :Welcome to the Internet Relay Network patrick!patrick@a3f7b2c19d4e.cloak.irc.al

* `/whois` shows the cloaked hostname and numeric 320 (`is a Cloaked Connection (Spoof)`).
* `/who` shows the cloaked hostname and IP.
* Other servers receive the cloaked identity via UNICK.
* K-lines match against the cloaked IP/hostname.
* I-line connection limits apply against the cloaked IP (e.g. limit 3 connections per cloak IP).

## Persistence

Cloak mappings are stored in memory in a hash table and persisted to disk at `<ircd_var_dir>/ircd.cloak`. The file format is pipe-delimited:

    a3f7b2c19d4e|patrick|2001:db8::1|1741824000

Fields: `hex|ident|real_ip|timestamp`

The file is:
* **Loaded** at startup (`cloak_init`)
* **Saved** on SIGTERM (`s_die`), on rehash, and on shutdown (`server_reboot`)
* **Written atomically** via a temporary file + rename
* **Restricted** to mode 0600 (contains real IPs)

Entries older than `CLOAK_ENTRY_TTL` are pruned when the file is loaded or saved.

## Operator Tools

### /stats L

Operators see a supplementary NOTICE for each cloaked client showing the real IP:

    :irc1.example NOTICE oper :Cloak info for patrick: real IP 2001:db8::1

Non-operators see only the cloaked IP.

### Cloak Database File

The `ircd.cloak` file can be searched directly for abuse lookups:

    $ grep a3f7b2c19d4e /usr/local/var/run/ircd.cloak
    a3f7b2c19d4e|patrick|2001:db8::1|1741824000

This maps a cloaked hostname back to the real IP and ident. The file is human-readable and greppable.

## Startup Checks

* If `CLOAK_SECRET` is `"change_me"`, ircd prints a fatal error and refuses to start.
* If `CLOAK_ULA_RANGE` cannot be parsed as a valid IPv6 /48, ircd prints a fatal error and refuses to start.
* If the cloak database file does not exist, ircd starts normally (no pre-existing mappings).

## Source Files

| File | Purpose |
|------|---------|
| `ircd/sha256.h` | SHA-256 and HMAC-SHA-256 declarations |
| `ircd/sha256.c` | Self-contained crypto implementation (~275 lines, public domain) |
| `ircd/s_cloak_ext.h` | Module extern declarations |
| `ircd/s_cloak.c` | Core cloak module: hash table, generation, persistence |
| `ircd/s_conf.c` | Integration point in `attach_Iline()` |
| `ircd/ircd.c` | Lifecycle hooks: init, save, shutdown |
| `ircd/s_serv.c` | Operator real IP visibility in `/stats L` |
| `support/config.h.dist` | Configuration defines |
| `support/Makefile.in` | Build rules |

## Relationship to SASL Cloaking

| | SASL Cloak | Server-Side Cloak |
|---|---|---|
| **Source** | SASL service sends L-message | ircd generates locally via HMAC-SHA256 |
| **IP range** | `SASL_CLOAK_IP_RANGE` | `CLOAK_ULA_RANGE` |
| **Hostname** | Set by SASL service | `<12hex>.<CLOAK_SUFFIX>` |
| **Priority** | Higher (checked first) | Lower (only if no SASL cloak) |
| **Persistence** | Managed by SASL service | `ircd.cloak` file |
| **Identity input** | Login name | ident + real IP |

Both use the same ircd infrastructure: `cloak_ip`, `cloak_tmp`, `IsCloaked()`, `SetCloaked()`, `get_client_ip()`, `get_client_addr()`.
