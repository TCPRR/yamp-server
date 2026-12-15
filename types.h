#pragma once
#include <openssl/ssl.h>
#include <cjson/cJSON.h>
#include "roles.h"

#define YAMP_DM                 0
#define YAMP_GC                 1

#define YAMP_FAMILY_SPACE       (1 << 8)
#define YAMP_FAMILY_MASK        0xFF00
#define YAMP_SUBTYPE_MASK       0x00FF

#define YAMP_SPACE_TEXT         (YAMP_FAMILY_SPACE | 0)
#define YAMP_SPACE_CATEGORY     (YAMP_FAMILY_SPACE | 1)
#define YAMP_SPACE_ANNOUNCEMENT (YAMP_FAMILY_SPACE | 2)
#define YAMP_SPACE_INDEX        (YAMP_FAMILY_SPACE | 3)

#define YAMP_IS_SPACE_TYPE(t)   (((t) & YAMP_FAMILY_MASK) == YAMP_FAMILY_SPACE)


typedef enum { F_ABSENT, F_NULL, F_SET, F_BAD } FieldState;

// ID Fields here are still kept 17 bytes for legacy compat with older DB entries, though modern YAMP uses 13 bytes
// Doesn't matter anyway, 17 can fit 13

// TODO: finish deprecating the type chat for the type YampChannel EVERYWHERE
typedef struct {
	uint64_t type; // 0 = DM, 1 = Space Channel
	char *where; // to be used in the APIs
	char *OtherGuy; // for DMs only, otherwise NULL.. CHECK AND DO NOT
	                // DEREFERENCE THAAT!
	char *GuildName; // Above but for guilds!
	char *ChannelName; // same same, but differeeeent :sob:
	char* GC_ID; // Group Chat ID
} chat;
typedef struct{
	char* status;
	char* RPCName;
	char* RPCDesc;
	char* RPCIcon;
} YampStatus;
typedef struct {
	int connected;
	int encrypt;
	int listener;
	unsigned long long fd;
	SSL *ssl;
	void* ptr; // scratch space, i.e. used by the CivetWeb WebSocket impl
	unsigned long long LastRegistration;
	unsigned long long LastEndpoint;
	int ratelimited;
	int idx; // useful for arrays of them if they are stored as ptrs
} Connection;

typedef struct YampUser YampUser;
typedef struct UserSession UserSession;
struct UserSession{
	Connection con;
	int device_type;
	char* device;
	char* token;
	YampUser* user;
	struct UserSession* prev;
	struct UserSession* next; // making this a doubly-linked list item too
};
struct YampUser {
	char id[17];
	char *username;
	char* displayname;
	char* description;
	char* pfp;
	YampStatus* status;
	char* banner;
	UserSession* sessions;
};

typedef struct {
	char id[17];
	char* name;
	int idx;
	YampPerms perms;
} YampRole;

typedef struct{
	char* key;
	char* val;
} MainRespOverride;

typedef struct YampChannel {
	int type;
	char id[16+1+16+1];
	char* name;
	char* icon; // Only used for GCs
	char* owner; // Only used for GCs and threads
	char* space; // Only used for channels and threads
	struct YampChannel** children;
	int nchildren;
	int pos;
	char* last_msg;
	char* parent;
	int npeople;
	YampUser** people;
} YampChannel;

typedef struct {
	char id[17];
	char* owner;
	char* name;
	char* displayname;
	char* icon;
	char* banner;
	char* description;
	int type;
	YampChannel** channels; // optional
	int nChannels; // optional
	YampRole** roles; // optional
	YampRole** ownRoles; // optional
	int nRoles; // optional
	int nOwnRoles; // optional
} YampSpace;


typedef struct{
	char* url;
	char* mime;
	char* filename;
} YampAttachment; // ALL HEAPP GUH

typedef struct YampMessage YampMessage;
typedef struct{
	char msg_id[17];
	YampUser* user;
	char* codepoint;
} YampReaction;
typedef struct {
	char uid[17];
	char mid[17];
} YampMention;
struct YampMessage {
	char id[16+1];
	YampUser* author;
	int type; // for later use
	uint64_t timestamp;
	char channel[16+1+16+1];
	char* content;
	struct YampMessage* reply;
	YampReaction** reactions;
	int nReactions;
	YampMention** mentions;
	int nMentions;
	YampAttachment** attachments; // damn
	int nAttachments;
};


// ENDPOINTS

typedef int(EndpointHandlerCB)(cJSON* PayloadParsed, cJSON* responsepayload,
								cJSON* responsebuild, Connection* con);
typedef struct {
	char endpoint[64];
	int RequiresAuth;
	EndpointHandlerCB* cb;
} EndpointHandler;