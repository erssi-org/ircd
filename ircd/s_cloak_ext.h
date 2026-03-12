/************************************************************************
 *   IRC - Internet Relay Chat, ircd/s_cloak_ext.h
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

#ifdef SERVER_CLOAK

#ifndef S_CLOAK_C
#define EXTERN extern
#else /* S_CLOAK_C */
#define EXTERN
#endif /* S_CLOAK_C */

EXTERN int cloak_init(void);
EXTERN int cloak_generate(aClient *cptr);
EXTERN void cloak_save(void);
EXTERN void cloak_shutdown(void);

#undef EXTERN

#endif /* SERVER_CLOAK */
