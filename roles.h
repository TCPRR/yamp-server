// roles.h
// A table for the role permissions in YAMP, can be shared from yampd to yampen
// winsped, 11/12/2026
#pragma once
#include <stdint.h>
// SQLite uses Signed 64-bit but just cast it, and do not do integer arithmetic
// on perms (you shouldn't do that anyway!)
typedef uint64_t YampPerms;

#define YAMP_PERM_NONE 0ULL
/* General */
// owner should use administrator no matter what btw
#define YAMP_PERM_VIEW_CHANNEL (1ULL << 0)
#define YAMP_PERM_MANAGE_SPACE (1ULL << 1)
#define YAMP_PERM_MANAGE_CHANNELS (1ULL << 2)
#define YAMP_PERM_MANAGE_ROLES (1ULL << 3)
#define YAMP_PERM_CREATE_INVITE (1ULL << 4)
#define YAMP_PERM_MANAGE_INVITES (1ULL << 5)
#define YAMP_PERM_INVITE_BOTS (1ULL << 6)

/* Members */
#define YAMP_PERM_KICK_MEMBERS (1ULL << 7)
#define YAMP_PERM_BAN_MEMBERS (1ULL << 8)
#define YAMP_PERM_TIMEOUT_MEMBERS (1ULL << 9)
#define YAMP_PERM_CHANGE_NICKNAME (1ULL << 10)
#define YAMP_PERM_MANAGE_NICKNAMES (1ULL << 11)

/* Text */
#define YAMP_PERM_SEND_MESSAGES (1ULL << 12)
#define YAMP_PERM_ATTACH_FILES (1ULL << 13)
#define YAMP_PERM_EMBED_LINKS (1ULL << 14)
#define YAMP_PERM_ADD_REACTIONS (1ULL << 15)
#define YAMP_PERM_READ_HISTORY (1ULL << 16)
#define YAMP_PERM_MENTION_EVERYONE (1ULL << 17)
#define YAMP_PERM_MANAGE_MESSAGES (1ULL << 18)
#define YAMP_PERM_PIN_MESSAGES (1ULL << 19)

/* Announcement channels */
#define YAMP_PERM_POST_ANNOUNCEMENTS (1ULL << 20)

#define YAMP_PERMS_MEMBER_DEFAULT                                              \
	(YAMP_PERM_VIEW_CHANNEL | YAMP_PERM_SEND_MESSAGES |                        \
	 YAMP_PERM_ATTACH_FILES | YAMP_PERM_EMBED_LINKS |                          \
	 YAMP_PERM_ADD_REACTIONS | YAMP_PERM_READ_HISTORY |                        \
	 YAMP_PERM_CREATE_INVITE | YAMP_PERM_CHANGE_NICKNAME)

#define YAMP_PERM_ADMINISTRATOR (1ULL << 63)
#define YAMP_PERM_ALL           ((1ULL << 22) - 1)

// check helper
#define YAMP_HAS_PERM(mask, p) \
    ((((mask) & YAMP_PERM_ADMINISTRATOR) != 0) || (((mask) & (p)) == (p)))