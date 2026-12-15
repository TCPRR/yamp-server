#pragma once

#define YAMP_SPACE_WITH_CHANNELS  (1u << 0)
#define YAMP_SPACE_WITH_ROLES     (1u << 1)
#define YAMP_SPACE_WITH_COUNTS    (1u << 2)
#define YAMP_SPACE_WITH_PERMS  (1u << 3)

#include <cjson/cJSON.h>
#include "types.h"
#include "globals.h"
#include "network.h"
typedef struct {
    char *id;     // the other mf
    int   outgoing;     // 1 = you sent it, 0 = you received it
} FriendReqEntry;

// Identifier generators
int GenerateID(char** id);
int GenerateID_Inline(char* id);
int GenerateToken_Inline(char* id);
int GenerateUploadToken_Inline(char* id);

// Status Objects
YampStatus* CreateOfflineStatus();
YampStatus* CreateOnlineStatus();
void FreeStatusObject(YampStatus* stat);
YampStatus* ParseStatusJSON(cJSON* status);

// User Objects
YampUser* ParseUserJSON(cJSON* rawusr);
cJSON *CreateUserJSON(YampUser *user);
int CreateUserJSONFromUsername(const char *name, cJSON **output);
int CreateUserJSONFromID(const char* id, cJSON** output);

int CreateUserObjectFromID(const char* id, YampUser** output);
int CreateUserSelfJSONFromID(char* name, cJSON** output);
int CreateUserSelfJSONFromUsername(char* name, cJSON** output);
void FreeUserObject(YampUser* u);
void FreeUserArray(YampUser** arr, int n);
int PushProfileUpdate(char* toID, char* fromID);

// Space Objects
YampSpace* CreateSpaceObjectFromID(char* id);
YampSpace* CreateSpaceObjectFromIDEx(const char* id, const char* viewer,
                                     uint32_t with);
cJSON* CreateSpaceJSONFromID(char* id);
cJSON* CreateSpaceJSONFromIDEx(const char* id, const char* viewer, uint32_t with);
cJSON* CreateSpaceJSON(YampSpace* in);
void FreeSpaceObject(YampSpace* in);
YampSpace* DupSpaceObject(YampSpace* in);
cJSON* CreateSpacesListJSONFromID(const char* name);
int UpdateSpace(char* id, YampSpace* newspace);
int PushSpaceUpdate(char* user, char* space_id);

// Functions
char* RegisterUserAccount(char* email, char* name, char* passwd);
cJSON* CreateFriendsListJSONFromUserID(const char* id);
int CreateConvListFromUserID(const char *name, cJSON **output);
int CreateChannelsListFromID(const char* id, char* parent, YampChannel*** output);
int CreateChannelsListJSONFromID(const char* id, char* parent, cJSON** output);
int CreateUsersOwnObjectFromUsername(char *name, cJSON **output);
char* CreateSpaceInvite(const char* space, int uses);
cJSON* GetSpaceDetailsFromInvite(const char* invite);

// Member listing funcs
cJSON* ListSpaceMembersJSONFromID(char* id);
int ListSpaceMembersObjectsFromID(char* id, YampUser*** out);

int PushEvent(Connection con, char *event, cJSON *data);
int PushRecvIM(char* toID, char* channel, YampMessage* msg, int nonce);
int PushStatusUpdate(char* toWho, char* who, YampStatus* status);
int PushFQ(char *toWho, char *fromWho);
void CreateFriendReq(char* sender, char* receiver);
int DestroyFriendReq(char* sender, char* receiver);
void CreateFriendship(char* sender, char* receiver);
int ListFriendReqs(const char *user, FriendReqEntry **out);
int IsInSpaceViaUserID(char* userid, char* spaceid);
int AreFriends(const char* user1, const char* user2);
int IsUserNameExisting(const char* user);
int IsSpaceNameExisting(const char* space);
char* GetSpaceIDFromName(char* name);
char* GetUserIDFromName(char* name);
int PushNewSpace(char* who, char* space_id);
int PushUpdatedRoles(char* space_id);
int PushNewChannel(char* user_id, YampChannel* ch);
int PushChannelUpdated(char* user_id, YampChannel* ch);
int PushChannelDeleted(char* user_id, char* ch);
int PushNewFriend(char* who, char* user_id);
YampUser ParseUserObject(cJSON* rawusr);
int UpdateUserProfile(char* id, YampUser newprofile);
char* GetSpaceFromChannelID(char* channel_id);

// Generic channel type (Unified Channels)
uint64_t GetChannelTypeFromID(const char* id);
YampChannel* CreateChannelObjectFromID(const char* id);
cJSON* CreateChannelJSON(YampChannel* channel);
void FreeChannelObject(YampChannel* ch);
int RegisterUnifiedChannel(char* id, int type);
int UnregisterUnifiedChannel(char* id);
int RegisterUnifiedChannel_GenRetry(char** id, int type);

// Space channels
char* CreateSpaceChannel(const char* space_id, const char* name, int type,
						 const char* parent, int pos);
int DeleteSpaceChannel(const char* space_id, const char* channel_id);

// GCs
char* CreateGC(YampUser* creator, int ninitmember, YampUser** initmembers);
int UpdateGC(YampChannel* conv);
int SetGCOwner(char* gcid, char* uid);
int IsGCOwner(char* uid, char* gcid);
int IsInGC(char* uid, char* gcid);
cJSON* ListGCMembersJSONFromID(const char* id);
int ListGCMembersObjectsFromID(char* id, YampUser*** out);
int GetGCMemberCount(char* gcid);
int AddMemberToGC(char* uid, char* gcid);
int RemoveMemberFromGC(const char* uid, const char* gcid);
int PushMemberJoined(char* userid, char* member_id, char* conv);
int PushMemberLeft(char* userid, char* member_id, char* conv);

// DMs
YampChannel* BuildDMConv(const char* a, const char* b);
char* CreateDM(char* starter, char* recipient);
int HasDMs(char* starter, char* recipient);

int PushJoinChannel(char* toID, char* fromID, char* channel);
int PushLeftChannel(char* toID, char* fromID, char* channel);
int PushTyping(char* toID, char* fromID, char* channel);


// Messages
YampMessage* CreateMessageTypeFromID(char* id);
int DeleteMessage(char* id);
void FreeMessageFields(YampMessage* msg);
void FreeMessageObject(YampMessage* msg);

int PushMessageDeleted(char* toID, char* message);

char* GetMessageAuthorID(const char* msg_id);
int MessageExists(const char* msg_id);

cJSON* CreateMessageObject(YampMessage* msg);
void InsertMessage(YampMessage* msg);

cJSON* GetMessageHistoryPage(const char* where, const char* before, int limit);
cJSON* GetMessageHistory(char* where);
char* GetLastMessageID(const char* channel_id);


// Roles & Security
int IsInChannelID(const YampUser* usr, char* id);
int IsInChannel(const YampUser* usr, const YampChannel* ch);
int GetUserPermsInSpace(char* uid, char* sid, YampPerms* out);
int CreateRole(char* space_id, int idx, char* name, char* init_id, YampPerms init_perms);
int GrantRole(char* role_id, char* space_id, char* user_id);
YampRole* CreateRoleObjectFromID(const char* sid, const char* rid);
int ListRoleObjectsFromSpaceID(const char* sid, YampRole*** out);
int GetRoleManageContext(char* uid, char* sid, int* top);
int GetRoleIdx(const char* sid, const char* rid, int* idx);
int DeleteRole(const char* sid, const char* rid);
int RevokeRole(const char* rid, const char* sid, const char* uid);
int UpdateRole(const char* sid, const char* rid, const char* name,
			   int set_perm, YampPerms perm);
int MoveRole(const char* sid, const char* rid, int new_idx, int* final_idx);
YampRole* GetUserTopRoleObject(const char* uid, const char* sid);
int ListUserRoleObjectsInSpace(const char* uid, const char* sid,
							   int include_base, YampRole*** out);
int ListUserRoleObjectsInSpace(const char* uid, const char* sid,
                               int include_base, YampRole*** out);
void FreeRoleArray(YampRole** arr, int n);
void FreeRoleObject(YampRole* r);
cJSON* CreateRolesArrayJSON(YampRole* const* roles, int n);

// Mentions
int InsertMention(YampMention* mention);
int ListMentionObjects(char* msg_id, YampMention*** out);
cJSON* ListMentionsJSON(char* msg_id);
YampMention* DupMentionObject(YampMention* mention);
void FreeMentionObject(YampMention* mention);
void FreeMentionArray(YampMention** mentions, int n);

// Attachments
YampAttachment* ParseAttachmentJSON(cJSON* json);
void FreeAttachmentTypeFields(YampAttachment* attach);
YampAttachment* DupAttachmentObject(YampAttachment* attachment);

// Reactions
cJSON* CreateReactionJSON(const YampReaction* r);
int ListReactionObjectsForID(const char* msg_id, YampReaction*** out);
void FreeReactionArray(YampReaction** arr, int n);
void FreeReactionObject(YampReaction* r);
void DeleteReactionsForMessageID(const char* msg_id);
int RemoveReaction(const char* msg_id, const char* user_id,
				   const char* codepoint);
int InsertReactionForMessageID(const char* msg_id, const char* user_id,
				    const char* codepoint);

// Space invites
int JoinSpaceViaInvite(const char* user_id, const char* code,
					   char** space_out);
