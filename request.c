#include "globals.h"
#include "handlers.h"
#include "helpers.h"
#include "hmap/hashmap.h"
#include "types.h"
#include <cjson/cJSON.h>
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
#include "config.h"
#include <unistd.h>
#include "http.h"
#include <arpa/inet.h>
typedef struct {
	int code;
	const char* msg;
} ErrorData;
static const ErrorData errors[] = {
	{0, "OK"},
	{1, "Not authenticated"},
	{2, "Forbidden"},
	{3, "Malformed request"},
	{4, "Internal server error"},
	{5, "Ratelimited"},
	{6, "Invalid credentials"},
	{7, "Not allowed as this user"},
	{8, "Already friends"},
	{9, "You cannot friend yourself (That's schizophrenia)"},
	{10, "No such object"},
	{11, "No such channel, malformed channel field?"},
	{12, "Above the maximum length of a text field"},
	{13, "Replied message does not exist"},
	{14, "Already in this space"},
	{15, "The group chat is full!"},
	{16, "Malformed envelope"},
	{17, "Cannot leave the group as the owner"},
};

static const char* ErrorMessage(int code) {
	for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
		if (errors[i].code == code)
			return errors[i].msg;
	}
	return "Unknown error";
}

void InsertError(cJSON* resp, int error) {
	cJSON_AddBoolToObject(resp, "success", error == 0);

	cJSON* err = cJSON_CreateObject();
	cJSON_AddNumberToObject(err, "code", error);
	cJSON_AddStringToObject(err, "message", ErrorMessage(error));
	cJSON_AddItemToObject(resp, "error", err);
}

#define HISTORY_DEFAULT_LIMIT 50
#define HISTORY_MAX_LIMIT 100

static YampUser* UserFromCon(const Connection* con) {
	UserSession search = {0};
	search.con = *con;
	return ((UserSession*)hashmap_get(UserSessionsByFD, &search))->user;
}
typedef void(EndpointHandlerCB)(cJSON* PayloadParsed, cJSON* responsepayload,
								cJSON* responsebuild);
typedef struct {
	char endpoint[64];
	EndpointHandlerCB* cb;
} EndpointHandler;
EndpointHandler* endpoints = NULL;
int nendpoints = 0;
void RegisterEndpoint(EndpointHandler* handler) {
	endpoints = realloc(endpoints, (nendpoints + 1) * sizeof(EndpointHandler));
	endpoints[nendpoints] = *handler;
	nendpoints++;
}
EndpointHandlerCB* GetEndpointHandler(char* endpoint) {
	for (int i = 0; i < nendpoints; i++) {
		if (strcmp(endpoints[i].endpoint, endpoint) == 0) {
			return endpoints[i].cb;
		}
	}
	return NULL;
}
#define RL_COST 1000
#define RL_DRAIN_PER_SEC 2000
#define RL_MAX 120000

static int64_t NowMs(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}


static int RateLimited(Connection* con) {
	int64_t now = NowMs();
	if (!con->ratelimited) {
		con->ratelimited = now;
	}
	int64_t elapsed = now - con->LastEndpoint;
	con->LastEndpoint = now;

	int64_t level = con->ratelimited - elapsed * RL_DRAIN_PER_SEC / 1000;
	if (level < 0)
		level = 0;

	level += RL_COST;
	if (level > RL_MAX + RL_COST)
		level = RL_MAX + RL_COST;

	con->ratelimited = (int32_t)level;
	return level > RL_MAX;
}

int ProcessRequest(char* payload, char** response, int sockid,
				   Connection* con) {
	cJSON* WireParsed = cJSON_Parse(payload);
	if (!WireParsed) {
		printf("Failed parsing, probably a client error or the servers "
			   "socketing code is faulty\n");
		return 0;
	}
	cJSON* PayloadParsed = cJSON_GetObjectItem(WireParsed, "payload");
	if (!PayloadParsed) {
		printf("Failed to find the payload, a broken client?\n");
		return 0;
	}
	cJSON* responsebuild = cJSON_CreateObject();
	cJSON* responsepayload = cJSON_CreateObject();

	if (RateLimited(con)) {
		InsertError(responsebuild, 5);
		goto finishresp;
	}
	char* type = cJSON_GetStringValue(cJSON_GetObjectItem(WireParsed, "type"));
	if (!type) {
		// minimal response
		cJSON_AddStringToObject(responsebuild, "type", "response");
		cJSON* reqid = cJSON_GetObjectItem(WireParsed, "reqid");
		if (reqid) {
			cJSON_AddItemToObject(responsebuild, "reqid",
								  cJSON_Duplicate(reqid, cJSON_True));
		}
		InsertError(responsebuild, 3);
		goto finishresp;
	}
	if (strcmp(type, "request") == 0) {
		cJSON_AddStringToObject(responsebuild, "type", "response");
		cJSON* reqid = cJSON_GetObjectItem(WireParsed, "reqid");
		if (reqid) {
			cJSON_AddItemToObject(responsebuild, "reqid",
								  cJSON_Duplicate(reqid, cJSON_True));
		}
		char* endpoint =
			cJSON_GetStringValue(cJSON_GetObjectItem(WireParsed, "endpoint"));
		if (!endpoint) {
			InsertError(responsebuild, 3);
			goto finishresp;
		}
		if (strcmp(endpoint, "auth") == 0) {
			char* token = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "token"));
			if (!(token)) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			char tokenhash[65];
			sha256_hex(token, tokenhash);
			const char* tsql =
				"SELECT \"user-id\", \"device\", \"device-type\" "
				"FROM \"sessions\" WHERE \"token\" = ?";
			sqlite3_stmt* tstmt;
			sqlite3_prepare_v2(DB, tsql, -1, &tstmt, NULL);
			sqlite3_bind_text(tstmt, 1, tokenhash, -1, SQLITE_STATIC);
			if (sqlite3_step(tstmt) != SQLITE_ROW) {
				sqlite3_finalize(tstmt);
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			char user_id[17];
			snprintf(user_id, sizeof(user_id), "%s",
					 (const char*)sqlite3_column_text(tstmt, 0));
			const unsigned char* dev_col = sqlite3_column_text(tstmt, 1);
			char* session_device =
				strdup(dev_col ? (const char*)dev_col : "Unknown");
			int session_device_type = sqlite3_column_int(tstmt, 2);
			sqlite3_finalize(tstmt);

			const char* sql =
				"SELECT name, display_name, id FROM users WHERE id = ?";
			sqlite3_stmt* stmt;
			sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
			sqlite3_bind_text(stmt, 1, user_id, -1, SQLITE_STATIC);
			if (sqlite3_step(stmt) == SQLITE_ROW) {
				printf("New socket authentication! FD %i | Username %s\n",
					   con->fd, sqlite3_column_text(stmt, 0));
				YampUser user_query;
				strncpy(user_query.id,
						(const char*)sqlite3_column_text(stmt, 2), 17);
				YampUser* user_query_result =
					hashmap_get(UsersByID, &user_query);
				YampUser* newUser;
				if (user_query_result &&
					user_query_result->sessions) { // Extra session
					UserSession* lastses = user_query_result->sessions;
					while (lastses->next) {
						lastses = lastses->next;
					}
					newUser = user_query_result;

					UserSession* newSession = calloc(1, sizeof(UserSession));
					newSession->con = *con;
					newSession->user = user_query_result;
					newSession->token = strdup(token);
					newSession->device = strdup(session_device);
					newSession->device_type = session_device_type;
					newSession->prev = lastses;

					lastses->next = newSession;

					hashmap_set(UserSessionsByFD, newSession);
				} else {
					newUser = malloc(sizeof(YampUser));
					*newUser = (YampUser){0};
					newUser->username =
						strdup((const char*)sqlite3_column_text(stmt, 0));
					newUser->displayname =
						strdup((const char*)sqlite3_column_text(stmt, 1));
					strncpy(newUser->id,
							(const char*)sqlite3_column_text(stmt, 2), 17);
					// newUser->con = *con;
					newUser->status = CreateOnlineStatus();


					UserSession* newSession = malloc(sizeof(UserSession));
					newSession->con = *con;
					newSession->user = newUser;
					newSession->token = strdup(token);
					newSession->device = strdup(session_device);
					newSession->device_type = session_device_type;
					newSession->prev = NULL;
					newSession->next = NULL;

					newUser->sessions = newSession;
					hashmap_set(UserSessionsByFD, newSession);
					hashmap_set(UsersByName, newUser);
					hashmap_set(UsersByID, newUser);
				}

				char** usrlist = NULL;
				int nusrlist = 0;
				cJSON* spaces;
				CreateSpacesListFromID(newUser->id, &spaces);
				cJSON_AddItemToObject(responsepayload, "spaces", spaces);
				usrlist = CollectRelatedUserIDs(newUser->id, 1, &nusrlist);
				for (int i = 0; i < nusrlist; i++) {
					PushStatusUpdate(usrlist[i], newUser->id, newUser->status);
				}
				cJSON* tmp;
				CreateUserSelfJSONFromID(newUser->id, &tmp);
				cJSON_AddItemToObject(responsepayload, "user", tmp);
				FriendReqEntry* fql = NULL;
				int c = ListFriendReqs(newUser->id, &fql);
				cJSON* incfq =
					cJSON_AddArrayToObject(responsepayload, "incoming_fq");
				cJSON* outfq =
					cJSON_AddArrayToObject(responsepayload, "outgoing_fq");
				for (int i = 0; i < c; i++) {
					cJSON* user = NULL;
					if (CreateUserJSONFromID(fql[i].id, &user) && user) {
						if (fql[i].outgoing) {
							cJSON_AddItemToArray(outfq, user);
						} else {
							cJSON_AddItemToArray(incfq, user);
						}
					}
					free(fql[i].id);
				}
				free(fql);
				cJSON_AddNumberToObject(responsepayload, "max_gc_members",
										config.gc_member_limit);
				// yes, this field is in bytes
				cJSON_AddNumberToObject(responsepayload, "max_upload_size",
										config.maxupload);
				cJSON* friends = CreateFriendsListJSONFromUserID(newUser->id);
				if (friends) {
					cJSON_AddItemToObject(responsepayload, "friends", friends);
				}
				cJSON* conversations;
				if (CreateConvListFromUserID(newUser->id, &conversations)) {
					cJSON_AddItemToObject(responsepayload, "conversations",
										  conversations);
				}
				for (int i = 0; i < nrespoverrides; i++) {
					cJSON_AddStringToObject(responsepayload,
											respoverrides[i].key,
											respoverrides[i].val);
				}
				InsertError(responsebuild, 0);
			} else {
				InsertError(responsebuild, 3);
			}
			sqlite3_finalize(stmt);
		} else if (strcmp(endpoint, "login") == 0) {
			char* email = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "email"));
			char* passwd = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "password"));
			char* device = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "device"));
			int device_type = cJSON_GetNumberValue(
				cJSON_GetObjectItem(PayloadParsed, "device_type"));

			if (!(email && passwd)) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			char hashedPassword[65];
			sha256_hex(passwd, hashedPassword);
			const char* sql = "SELECT id FROM users WHERE email "
							  "= ? AND password = ?";
			sqlite3_stmt* stmt;
			sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
			sqlite3_bind_text(stmt, 1, email, -1, SQLITE_STATIC);
			sqlite3_bind_text(stmt, 2, hashedPassword, -1, SQLITE_STATIC);
			if (sqlite3_step(stmt) != SQLITE_ROW) {
				InsertError(responsebuild, 3);
				sqlite3_finalize(stmt);
				goto finishresp;
			}
			char* user_id = strdup(sqlite3_column_text(stmt, 0));
			sqlite3_finalize(stmt);

			sqlite3_stmt* stmt2;
			char token[257];
			GenerateToken_Inline(token);
			char tokenhash[65];
			sha256_hex(token, tokenhash);
			const char* token_sql =
				"INSERT INTO \"sessions\" (\"user-id\", \"device\", "
				"\"device-type\", \"token\") VALUES (?, ?, ?, ?)";
			sqlite3_prepare_v2(DB, token_sql, -1, &stmt2, NULL);
			sqlite3_bind_text(stmt2, 1, user_id, -1, SQLITE_STATIC);
			sqlite3_bind_text(stmt2, 2, device, -1, SQLITE_STATIC);
			sqlite3_bind_int(stmt2, 3, device_type);
			sqlite3_bind_text(stmt2, 4, tokenhash, -1, SQLITE_STATIC);
			if (sqlite3_step(stmt2) != SQLITE_DONE) {
				free(user_id);
				InsertError(responsebuild, 6);
				sqlite3_finalize(stmt);
				goto finishresp;
			}
			cJSON_AddStringToObject(responsepayload, "token", token);
			InsertError(responsebuild, 0);
			free(user_id);
		} else if (strcmp(endpoint, "register") == 0) {
			if (time(NULL) - con->LastRegistration < 300) {
				InsertError(responsebuild, 5);
				goto finishresp;
			}

			char* email = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "email"));
			char* name = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "username"));
			char* passwd = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "password"));
			char* device = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "device"));
			int device_type = cJSON_GetNumberValue(
				cJSON_GetObjectItem(PayloadParsed, "device_type"));

			if (!(email && passwd && device && name)) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			char* user_id = RegisterUserAccount(email, name, passwd);
			if (!user_id) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}

			char token[257];
			GenerateToken_Inline(token);
			char tokenhash[65];
			sha256_hex(token, tokenhash);
			const char* token_sql =
				"INSERT INTO \"sessions\" (\"user-id\", \"device\", "
				"\"device-type\", \"token\") VALUES (?, ?, ?, ?)";
			sqlite3_stmt* stmt2;
			sqlite3_prepare_v2(DB, token_sql, -1, &stmt2, NULL);
			sqlite3_bind_text(stmt2, 1, user_id, -1, SQLITE_STATIC);
			sqlite3_bind_text(stmt2, 2, device, -1, SQLITE_STATIC);
			sqlite3_bind_int(stmt2, 3, device_type);
			sqlite3_bind_text(stmt2, 4, tokenhash, -1, SQLITE_STATIC);
			if (sqlite3_step(stmt2) != SQLITE_DONE) {
				free(user_id);
				InsertError(responsebuild, 3);
				sqlite3_finalize(stmt2);
				goto finishresp;
			}
			InsertError(responsebuild, 0);
			free(user_id);

			cJSON_AddStringToObject(responsepayload, "token", token);

			con->LastRegistration = time(NULL);
		} else if (strcmp(endpoint, "ListFriends") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;

			if (usr->username) {
				cJSON* tmp = CreateFriendsListJSONFromUserID(usr->id);
				if (tmp)
					cJSON_AddItemToObject(responsepayload, "friends", tmp);
			}
		} else if (strcmp(endpoint, "ListConversations") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			cJSON* tmp;
			if (usr->username) {
				if (CreateConvListFromUserID(usr->id, &tmp)) {
					cJSON_AddItemToObject(responsepayload, "conversations",
										  tmp);
				}
			}
		} else if (strcmp(endpoint, "StartDM") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* recipient = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "recipient"));
			if (!recipient) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			if (strcmp(recipient, usr->id) == 0) {
				InsertError(responsebuild, 9);
				goto finishresp;
			}

			YampUser* target = NULL;
			if (!CreateUserObjectFromID(recipient, &target)) {
				InsertError(responsebuild, 10);
				goto finishresp;
			}
			FreeUserObject(target);

			if (!HasDMs(usr->id, recipient)) {
				char* id = CreateDM(usr->id, recipient);
				if (!id) {
					InsertError(responsebuild, 4);
					goto finishresp;
				}
				YampChannel* ch = CreateChannelObjectFromID(id);
				free(id);
				if (ch) {
					PushNewChannel(usr->id, ch);
					PushNewChannel(recipient, ch);
					FreeChannelObject(ch);
				}
			}
			InsertError(responsebuild, 0);
		} else if (strcmp(endpoint, "CreateGC") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			cJSON* initial_members =
				cJSON_GetObjectItem(PayloadParsed, "members");
			if (!initial_members) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			YampUser** parsed_initmem =
				malloc(cJSON_GetArraySize(initial_members) * sizeof(YampUser*));
			int validusers = 0;
			for (int i = 0; i < cJSON_GetArraySize(initial_members); i++) {
				YampUser* usr;
				if (CreateUserObjectFromID(
						cJSON_GetArrayItem(initial_members, i)->valuestring,
						&usr)) {
					parsed_initmem[i] = usr;
					validusers++;
				}
			}
			if (validusers - 1 > config.gc_member_limit) {
				FreeUserArray(parsed_initmem, validusers);
				InsertError(responsebuild, 15);
				goto finishresp;
			}
			char* id = CreateGC(usr, validusers, parsed_initmem);
			YampChannel* gc = CreateChannelObjectFromID(id);
			for (int i = 0; i < validusers; i++) {
				PushNewChannel(parsed_initmem[i]->id, gc);
			}
			PushNewChannel(usr->id, gc);
			FreeUserArray(parsed_initmem, validusers);
			FreeChannelObject(gc);
			InsertError(responsebuild, 0);
		} else if (strcmp(endpoint, "GC_Edit") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			cJSON* new_name_j = cJSON_GetObjectItem(PayloadParsed, "name");
			cJSON* new_icon_j = cJSON_GetObjectItem(PayloadParsed, "icon");
			char* new_name = cJSON_GetStringValue(new_name_j);
			char* new_icon = cJSON_GetStringValue(new_icon_j);
			char* gcid =
				cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "gc"));
			if (!gcid) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			YampChannel* gc;
			gc = CreateChannelObjectFromID(gcid);
			if (!gc || gc->type != YAMP_GC) {
				InsertError(
					responsebuild,
					2); // Return forbidden so they cannot probe if GCs exist
				goto finishresp;
			}
			if (new_name_j) {
				if (cJSON_IsNull(new_name_j)) {
					gc->name = NULL;
				} else {
					gc->name = dup0(new_name);
				}
			}
			if (new_icon_j) {
				if (cJSON_IsNull(new_icon_j)) {
					gc->icon = NULL;
				} else {
					gc->icon = dup0(new_icon);
				}
			}
			if (IsInGC(usr->id, gcid)) {
				UpdateGC(gc);
				YampUser** members;
				int n = ListGCMembersObjectsFromID(gcid, &members);
				for (int i = 0; i < n; i++) {
					PushChannelUpdated(members[i]->id, gc);
				}
				FreeUserArray(members, n);
				InsertError(responsebuild, 0);
			} else {
				InsertError(responsebuild, 2);
			}
			FreeChannelObject(gc);
		} else if (strcmp(endpoint, "GC_AddMember") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* userid = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "user"));
			char* gcid =
				cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "gc"));
			if (!userid) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			if (!gcid) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}

			// validate that the GC even exists
			int type = GetChannelTypeFromID(gcid);
			if (type != YAMP_GC) { // type is -1 on missing, so this validates
								   // that the GC exists too
				InsertError(
					responsebuild,
					2); // Return forbidden so they cannot probe if GCs exist
				goto finishresp;
			}
			if (GetGCMemberCount(gcid) >= config.gc_member_limit) {
				InsertError(responsebuild, 15);
				goto finishresp;
			}
			if (IsInGC(usr->id, gcid) && !IsInGC(userid, gcid)) {
				AddMemberToGC(userid, gcid);
				YampChannel* ch = CreateChannelObjectFromID(gcid);
				YampUser** members;
				int n = ListGCMembersObjectsFromID(gcid, &members);
				PushNewChannel(userid, ch);
				for (int i = 0; i < n; i++) {
					PushMemberJoined(members[i]->id, userid, gcid);
				}
				FreeUserArray(members, n);
				FreeChannelObject(ch);
				InsertError(responsebuild, 0);
			} else {
				InsertError(responsebuild, 2);
			}
		} else if (strcmp(endpoint, "GC_KickMember") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* userid = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "user"));
			char* gcid =
				cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "gc"));
			if (!userid) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			if (!gcid) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			if (IsGCOwner(usr->id, gcid) && IsInGC(userid, gcid)) {
				RemoveMemberFromGC(userid, gcid);
				YampUser** members;
				int n = ListGCMembersObjectsFromID(gcid, &members);
				for (int i = 0; i < n; i++) {
					PushMemberLeft(members[i]->id, userid, gcid);
				}
				FreeUserArray(members, n);
				PushChannelDeleted(userid, gcid);
				InsertError(responsebuild, 0);
			} else {
				InsertError(responsebuild, 2);
			}
		} else if (strcmp(endpoint, "LeaveGC") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* gcid =
				cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "gc"));
			if (!gcid) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			if (IsInGC(usr->id, gcid)) {
				if (IsGCOwner(usr->id, gcid)) {
					InsertError(responsebuild, 17);
					goto finishresp;
				}
				RemoveMemberFromGC(usr->id, gcid);
				YampUser** members;
				int n = ListGCMembersObjectsFromID(gcid, &members);
				for (int i = 0; i < n; i++) {
					PushMemberLeft(members[i]->id, usr->id, gcid);
				}
				FreeUserArray(members, n);
				PushChannelDeleted(usr->id, gcid);
				InsertError(responsebuild, 0);
			} else {
				InsertError(responsebuild, 3);
			}
		} else if (strcmp(endpoint, "GC_TransferOwnership") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* userid = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "user"));
			char* gcid =
				cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "gc"));
			if (!userid) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			if (!gcid) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			if (IsGCOwner(usr->id, gcid)) {
				SetGCOwner(gcid, userid);
				YampUser** members;
				YampChannel* ch = CreateChannelObjectFromID(gcid);
				int n = ListGCMembersObjectsFromID(gcid, &members);
				for (int i = 0; i < n; i++) {
					PushChannelUpdated(members[i]->id, ch);
				}
				FreeUserArray(members, n);
				FreeChannelObject(ch);
				InsertError(responsebuild, 0);
			} else {
				InsertError(responsebuild, 2);
			}
		} else if (strcmp(endpoint, "ListSpaceMembers") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* space = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "space"));
			if (!space) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			if (!IsInSpaceViaUserID(usr->id, space)) {
				InsertError(responsebuild, 2);
				goto finishresp;
			}
			cJSON* tmp;
			tmp = ListSpaceMembersJSONFromID(space);
			cJSON_AddItemToObject(responsepayload, "space_members", tmp);
		} else if (strcmp(endpoint, "SendMessage") == 0) {
			char* content = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "content"));
			if (!content) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* fromWho = usr->id;
			char* where = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "channel"));
			char* reply = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "reply_id"));
			int nonce = cJSON_GetNumberValue(
				cJSON_GetObjectItem(PayloadParsed, "nonce"));
			cJSON* attachments =
				cJSON_GetObjectItem(PayloadParsed, "attachments");
			if (!where) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			if (!CanAccessChat(usr, where)) {
				InsertError(responsebuild, 2);
				goto finishresp;
			}
			int chtype = GetChannelTypeFromID(where);
			if (chtype == -1) {
				InsertError(responsebuild, 2);
				goto finishresp;
			}

			YampMessage msg = {0};
			strcpy(msg.channel, where);
			CreateUserObjectFromID(fromWho, &msg.author);
			msg.timestamp = time(NULL);
			msg.type = 0;
			msg.content = strdup(content);
			if (reply) {
				msg.reply = CreateMessageTypeFromID(reply);
				if (!msg.reply) {
					InsertError(responsebuild, 13);
					goto finishresp;
				}
			}
			if (attachments && cJSON_IsArray(attachments)) {
				for (int i = 0; i < cJSON_GetArraySize(attachments); i++) {
					YampAttachment* ret =
						ParseAttachmentJSON(cJSON_GetArrayItem(attachments, i));
					if (ret) {
						msg.attachments = realloc(msg.attachments,
												  (msg.nAttachments + 1) *
													  sizeof(YampAttachment*));
						msg.attachments[msg.nAttachments] = ret;
						msg.nAttachments++;
					}
				}
			}
			GenerateID_Inline(msg.id);
			InsertMessage(&msg);
			if (YAMP_IS_SPACE_TYPE(chtype)) {
				int outputLen;
				char* space_id = GetSpaceFromChannelID(where);
				cJSON* start = ListSpaceMembersJSONFromID(space_id);
				for (int i = 0; i < cJSON_GetArraySize(start); i++) {
					cJSON* user = cJSON_GetArrayItem(start, i);
					PushRecvIM(cJSON_GetObjectItem(user, "id")->valuestring,
							   where, &msg, nonce);
				}
				free(space_id);
				cJSON_Delete(start);
			} else if (chtype == YAMP_DM) {
				YampChannel* ch = CreateChannelObjectFromID(where);
				PushRecvIM(ch->people[0]->id, where, &msg, nonce);
				PushRecvIM(ch->people[1]->id, where, &msg, nonce);
				FreeChannelObject(ch);
			} else if (chtype == YAMP_GC) {
				int outputLen;
				cJSON* start = ListGCMembersJSONFromID(where);
				for (int i = 0; i < cJSON_GetArraySize(start); i++) {
					cJSON* user = cJSON_GetArrayItem(start, i);
					PushRecvIM(cJSON_GetObjectItem(user, "id")->valuestring,
							   where, &msg, nonce);
				}
				cJSON_Delete(start);
			}
			FreeMessageFields(&msg);
			free(msg.reply); // NULL free is no-op so do not check that
			InsertError(responsebuild, 0);
		} else if (strcmp(endpoint, "DeleteMessage") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* message = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "message_id"));
			if (!message) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			YampMessage* msg = CreateMessageTypeFromID(message);
			if (!msg) {
				InsertError(responsebuild, 7);
				goto finishresp;
			}
			if (strcmp(msg->author->id, usr->id) != 0) {
				FreeMessageObject(msg);
				InsertError(responsebuild, 7);
				goto finishresp;
			}
			if (!DeleteMessage(message)) {
				FreeMessageObject(msg);
				InsertError(responsebuild, 4);
				goto finishresp;
			}

			int chtype = GetChannelTypeFromID(msg->channel);
			int n = 0;
			char** ids = CollectChannelMemberIDs(msg->channel, chtype, &n);
			for (int i = 0; i < n; i++)
				PushMessageDeleted(ids[i], msg->id);
			FreeIDList(ids, n);

			FreeMessageObject(msg);
			InsertError(responsebuild, 0);
		} else if (strcmp(endpoint, "GetChannels") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* guild = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "space"));
			if (!guild) {
				InsertError(responsebuild, 2);
				goto finishresp;
			}
			if (!IsInSpaceViaUserID(usr->id, guild)) {
				InsertError(responsebuild, 2);
				goto finishresp;
			}
			cJSON* channels;
			CreateChannelsListJSONFromID(guild, NULL, &channels);
			cJSON_AddItemToObject(responsepayload, "channels", channels);
			InsertError(responsebuild, 0);
		} else if (strcmp(endpoint, "GetUserDetails") == 0) {
			// add security here for later
			cJSON* details;
			char* name = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "name"));
			if (!name) {
				InsertError(responsebuild, 2);
				goto finishresp;
			}
			CreateUserJSONFromUsername(name, &details);
			cJSON_AddItemToObject(responsepayload, "user", details);
			InsertError(responsebuild, 0);
		} else if (strcmp(endpoint, "GetSpaceDetails") == 0) {
			char* space = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "space"));
			if (!space) {
				InsertError(responsebuild, 2);
				goto finishresp;
			}
			cJSON* details;
			CreateSpaceObjectFromID(space, &details);
			cJSON_AddItemToObject(responsepayload, "space", details);
			InsertError(responsebuild, 0);
		} else if (strcmp(endpoint, "GetMessageHistory") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;

			const char* where = cJSON_GetStringValue(
				cJSON_GetObjectItemCaseSensitive(PayloadParsed, "channel"));
			if (!where) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}

			if (!CanAccessChat(usr, where)) {
				InsertError(responsebuild, 2);
				goto finishresp;
			}

			int limit = HISTORY_DEFAULT_LIMIT;
			cJSON* jlimit =
				cJSON_GetObjectItemCaseSensitive(PayloadParsed, "limit");
			if (jlimit) {
				if (!cJSON_IsNumber(jlimit)) {
					InsertError(responsebuild, 3);
					goto finishresp;
				}
				limit = jlimit->valueint;
				if (limit < 1)
					limit = 1;
				if (limit > HISTORY_MAX_LIMIT)
					limit = HISTORY_MAX_LIMIT;
			}
			const char* before =
				cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(
					PayloadParsed, "before")); // null is newest

			cJSON* messages = GetMessageHistoryPage(where, before, limit + 1);
			if (!messages) {
				InsertError(responsebuild, 4);
				goto finishresp;
			}

			bool has_more = cJSON_GetArraySize(messages) > limit;
			if (has_more)
				cJSON_DeleteItemFromArray(messages, 0);

			if (!cJSON_AddItemToObject(responsepayload, "messages", messages)) {
				cJSON_Delete(messages);
				InsertError(responsebuild, 4);
				goto finishresp;
			}
			cJSON_AddBoolToObject(responsepayload, "has_more", has_more);
			InsertError(responsebuild, 0);
		} else if (strcmp(endpoint, "RepositionChannel") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			char* space = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "space"));
			char* id = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "channel_id"));
			cJSON* positem = cJSON_GetObjectItem(PayloadParsed, "position");

			if (!space || !id || !cJSON_IsNumber(positem)) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}

			int newpos = positem->valueint;

			const char* getsql = "SELECT \"pos\" FROM \"channels\" "
								 "WHERE \"space\" = ? AND \"id\" = ?";

			sqlite3_stmt* stmt;
			if (sqlite3_prepare_v2(DB, getsql, -1, &stmt, NULL) != SQLITE_OK) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}

			sqlite3_bind_text(stmt, 1, space, -1, SQLITE_STATIC);
			sqlite3_bind_text(stmt, 2, id, -1, SQLITE_STATIC);

			if (sqlite3_step(stmt) != SQLITE_ROW) {
				sqlite3_finalize(stmt);
				InsertError(responsebuild, 4);
				goto finishresp;
			}

			int oldpos = sqlite3_column_int(stmt, 0);
			sqlite3_finalize(stmt);

			if (oldpos == newpos) {
				InsertError(responsebuild, 0);
				goto finishresp;
			}
			const char* tempsql = "UPDATE \"channels\" SET \"pos\" = -1 "
								  "WHERE \"space\" = ? AND \"id\" = ?";

			if (sqlite3_prepare_v2(DB, tempsql, -1, &stmt, NULL) != SQLITE_OK) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}

			sqlite3_bind_text(stmt, 1, space, -1, SQLITE_STATIC);
			sqlite3_bind_text(stmt, 2, id, -1, SQLITE_STATIC);
			sqlite3_step(stmt);
			sqlite3_finalize(stmt);

			if (newpos < oldpos) {
				const char* sql = "UPDATE \"channels\" "
								  "SET \"pos\" = \"pos\" + 1 "
								  "WHERE \"space\" = ? "
								  "AND \"pos\" >= ? AND \"pos\" < ?";

				if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK) {
					InsertError(responsebuild, 1);
					goto finishresp;
				}

				sqlite3_bind_text(stmt, 1, space, -1, SQLITE_STATIC);
				sqlite3_bind_int(stmt, 2, newpos);
				sqlite3_bind_int(stmt, 3, oldpos);
			} else {
				const char* sql = "UPDATE \"channels\" "
								  "SET \"pos\" = \"pos\" - 1 "
								  "WHERE \"space\" = ? "
								  "AND \"pos\" > ? AND \"pos\" <= ?";

				if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK) {
					InsertError(responsebuild, 1);
					goto finishresp;
				}

				sqlite3_bind_text(stmt, 1, space, -1, SQLITE_STATIC);
				sqlite3_bind_int(stmt, 2, oldpos);
				sqlite3_bind_int(stmt, 3, newpos);
			}

			sqlite3_step(stmt);
			sqlite3_finalize(stmt);

			const char* setsql = "UPDATE \"channels\" SET \"pos\" = ? "
								 "WHERE \"space\" = ? AND \"id\" = ?";

			if (sqlite3_prepare_v2(DB, setsql, -1, &stmt, NULL) != SQLITE_OK) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}

			sqlite3_bind_int(stmt, 1, newpos);
			sqlite3_bind_text(stmt, 2, space, -1, SQLITE_STATIC);
			sqlite3_bind_text(stmt, 3, id, -1, SQLITE_STATIC);

			sqlite3_step(stmt);
			sqlite3_finalize(stmt);

			InsertError(responsebuild, 0);

		} else if (strcmp(endpoint, "CreateSpace") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* fromWho = usr->id;
			char* id = NULL;
			GenerateID(&id);
			const char* sql = "INSERT INTO \"spaces\" (\"id\", \"name\", "
							  "\"display_name\", \"type\", \"description\", "
							  "\"icon\", \"banner\", \"owner\") VALUES (?, ?, "
							  "?, ?, ?, ?, ?, ?)";
			sqlite3_stmt* stmt;
			sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
			char* name = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "name"));
			char* display_name = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "display_name"));
			cJSON* descriptionp =
				cJSON_GetObjectItem(PayloadParsed, "description");
			cJSON* iconp = cJSON_GetObjectItem(PayloadParsed, "icon");
			cJSON* bannerp = cJSON_GetObjectItem(PayloadParsed, "banner");
			int type = cJSON_GetNumberValue(
				cJSON_GetObjectItem(PayloadParsed, "space_type"));
			if (!name || !display_name) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			if (descriptionp && !cJSON_IsString(descriptionp)) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			if (iconp && !cJSON_IsString(iconp)) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			if (bannerp && !cJSON_IsString(bannerp)) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);
			sqlite3_bind_text(stmt, 2, name, -1, SQLITE_STATIC);
			sqlite3_bind_text(stmt, 3, display_name, -1, SQLITE_STATIC);
			sqlite3_bind_int(stmt, 4, type);
			sqlite3_bind_text(stmt, 5,
							  descriptionp ? descriptionp->valuestring : "", -1,
							  SQLITE_STATIC);
			sqlite3_bind_text(stmt, 6, iconp ? iconp->valuestring : "", -1,
							  SQLITE_STATIC);
			sqlite3_bind_text(stmt, 7, bannerp ? bannerp->valuestring : "", -1,
							  SQLITE_STATIC);
			sqlite3_bind_text(stmt, 8, usr->id, -1, SQLITE_STATIC);
			sqlite3_step(stmt);
			sqlite3_finalize(stmt);
			const char* csql = "INSERT INTO \"channels\" (\"name\", \"pos\", "
							   "\"space\", \"id\") VALUES (?, ?, ?, ?)";
			sqlite3_stmt* cstmt;
			sqlite3_prepare_v2(DB, csql, -1, &cstmt, NULL);
			sqlite3_bind_text(cstmt, 1, "general", -1, SQLITE_STATIC);
			sqlite3_bind_int(cstmt, 2, 0);
			sqlite3_bind_text(cstmt, 3, id, -1, SQLITE_STATIC);
			char* channel_id = NULL;
			GenerateID(&channel_id);
			sqlite3_bind_text(cstmt, 4, channel_id, -1, SQLITE_STATIC);
			sqlite3_step(cstmt);
			sqlite3_finalize(cstmt);
			const char* msql =
				"INSERT INTO \"user-space\" (\"user-id\", \"space-id\", "
				"\"pos\") "
				"VALUES (?, ?, COALESCE((SELECT MAX(\"pos\") + 1 FROM "
				"\"user-space\" WHERE \"user-id\" = ?), 0))";
			sqlite3_stmt* mstmt;
			sqlite3_prepare_v2(DB, msql, -1, &mstmt, NULL);
			sqlite3_bind_text(mstmt, 1, usr->id, -1, SQLITE_STATIC);
			sqlite3_bind_text(mstmt, 2, id, -1, SQLITE_STATIC);
			sqlite3_bind_text(mstmt, 3, usr->id, -1, SQLITE_STATIC);
			int mret = sqlite3_step(mstmt);
			sqlite3_finalize(mstmt);
			if (!(mret == SQLITE_DONE)) {
				printf("%s\n", sqlite3_errmsg(DB));
				InsertError(responsebuild, 4);
			} else {
				InsertError(responsebuild, 0);
			}
			PushNewSpace(fromWho, id);
			free(id);
			free(channel_id);
		} else if (strcmp(endpoint, "CreateChannel") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* space = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "space"));
			char* name = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "name"));
			cJSON* positem = cJSON_GetObjectItem(PayloadParsed, "position");
			cJSON* typeitem = cJSON_GetObjectItem(PayloadParsed, "type");
			cJSON* parentitem = cJSON_GetObjectItem(PayloadParsed, "parent");

			if (!space || !name) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			// getstringval from cjson returns null when you give null, so this
			// would work if they didnt provide a parent too, as a root channel
			char* channelid = CreateSpaceChannel(
				space, name, typeitem->valueint,
				cJSON_GetStringValue(parentitem),
				(positem && !cJSON_IsNull(positem)) ? positem->valueint : -1);
			if (!channelid) {
				InsertError(responsebuild, 4);
				goto finishresp;
			}
			InsertError(responsebuild, 0);
			YampChannel* ch = CreateChannelObjectFromID(channelid);
			cJSON* spacemembers = ListSpaceMembersJSONFromID(space);
			for (int i = 0; i < cJSON_GetArraySize(spacemembers); i++) {
				cJSON* user = cJSON_GetArrayItem(spacemembers, i);
				PushNewChannel(cJSON_GetObjectItem(user, "id")->valuestring,
							   ch);
			}
			FreeChannelObject(ch);
			cJSON_Delete(spacemembers);
			free(channelid);
		} else if (strcmp(endpoint, "DeleteChannel") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* channel = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "channel"));
			char* space_id = GetSpaceFromChannelID(channel);
			if (IsInSpaceViaUserID(usr->id, space_id)) {
				DeleteSpaceChannel(space_id, channel);
			} else {
				InsertError(responsebuild, 2); // Forbidden
			}
			free(space_id);
		} else if (strcmp(endpoint, "SendFriendReq") == 0) {
			char* target =
				cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "to"));
			if (!target) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}

			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;

			char* targetid = (char*)GetUserIDFromName(target);
			if (!targetid) {
				InsertError(responsebuild, 10);
				goto finishresp;
			}

			if (strcmp(usr->id, targetid) == 0) {
				InsertError(responsebuild, 9);
			} else if (AreFriends(usr->id, targetid)) {
				InsertError(responsebuild, 8);
			} else {
				CreateFriendReq(usr->id, targetid);
				PushFQ(targetid, usr->id);
				InsertError(responsebuild, 0);
			}
			free(targetid);
		} else if (strcmp(endpoint, "AcceptFriendReq") == 0) {
			char* sender = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "user"));
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;

			if (DestroyFriendReq(sender, usr->id)) {
				if (!AreFriends(sender, usr->id)) {
					CreateFriendship(sender, usr->id);
					PushNewFriend(sender, usr->id);
					PushNewFriend(usr->id, sender);
					InsertError(responsebuild, 0);
				} else {
					InsertError(responsebuild, 8);
				}
			} else {
				InsertError(responsebuild, 10); // no such request
			}
		} else if (strcmp(endpoint, "DenyFriendReq") == 0) {
			char* sender = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "user"));
			if (!sender) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			if (!AreFriends(sender, usr->id)) {
				DestroyFriendReq(sender, usr->id);
				InsertError(responsebuild, 0);
			} else {
				InsertError(responsebuild, 8);
			}
		} else if (strcmp(endpoint, "CreateSpaceInvite") == 0) {
			char* space = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "space"));
			if (!space) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			if (IsInSpaceViaUserID(usr->id, space)) {
				int uses = cJSON_GetNumberValue(
					cJSON_GetObjectItem(PayloadParsed, "uses"));
				if (uses < 0 || uses > 320) {
					InsertError(responsebuild, 3);
					goto finishresp;
				}
				char* code = CreateSpaceInvite(space, uses);
				if (code) {
					cJSON_AddStringToObject(responsepayload, "invite_code",
											code);
				} else {
					InsertError(responsebuild, 4);
					goto finishresp;
				}
				InsertError(responsebuild, 0);
			} else {
				InsertError(responsebuild, 2);
			}
		} else if (strcmp(endpoint, "JoinSpace") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;

			char* code = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "code"));
			if (!code || strlen(code) != 8) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}

			char* space_id = NULL;
			int err = JoinSpaceViaInvite(usr->id, code, &space_id);
			if (err) {
				InsertError(responsebuild, err);
				goto finishresp;
			}

			cJSON* details = NULL;
			if (CreateSpaceObjectFromID(space_id, &details))
				cJSON_AddItemToObject(responsepayload, "space", details);

			PushNewSpace(usr->id, space_id);
			free(space_id);
			InsertError(responsebuild, 0);
		} else if (strcmp(endpoint, "UpdateUserProfile") == 0) {

			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;

			YampUser oldusr = *usr;
			YampUser newusr = oldusr;

			cJSON* profile = cJSON_GetObjectItem(PayloadParsed, "profile");
			if (!profile) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			char* name =
				cJSON_GetStringValue(cJSON_GetObjectItem(profile, "name"));
			char* displayname = cJSON_GetStringValue(
				cJSON_GetObjectItem(profile, "display_name"));
			char* pfp =
				cJSON_GetStringValue(cJSON_GetObjectItem(profile, "avatar"));
			int hasPfp = cJSON_GetObjectItem(profile, "avatar")
							 ? 1
							 : 0; // if it was explicitly nulled we would know
			char* banner =
				cJSON_GetStringValue(cJSON_GetObjectItem(profile, "banner"));
			char* desc = cJSON_GetStringValue(
				cJSON_GetObjectItem(profile, "description"));
			char* new_display = displayname ? strdup(displayname) : NULL;
			char* new_pfp = pfp ? strdup(pfp) : NULL;
			char* new_banner = banner ? strdup(banner) : NULL;
			char* new_desc = desc ? strdup(desc) : NULL;

			YampUser tmp = *usr; // only for the DB call
			if (new_display)
				tmp.displayname = new_display;
			if (hasPfp)
				tmp.pfp = new_pfp;
			if (new_banner)
				tmp.banner = new_banner;
			if (new_desc)
				tmp.description = new_desc;

			if (!UpdateUserProfile(usr->id, tmp)) {
				free(new_display);
				free(new_pfp);
				free(new_banner);
				free(new_desc);
				InsertError(responsebuild, 4);
				goto finishresp;
			}

			if (new_display) {
				free(usr->displayname);
				usr->displayname = new_display;
			}
			if (new_pfp) {
				free(usr->pfp);
				usr->pfp = new_pfp;
			}
			if (new_banner) {
				free(usr->banner);
				usr->banner = new_banner;
			}
			if (new_desc) {
				free(usr->description);
				usr->description = new_desc;
			}

			int nids = 0;
			char** ids = CollectRelatedUserIDs(newusr.id, 1, &nids);
			for (int i = 0; i < nids; i++)
				PushProfileUpdate(ids[i], newusr.id);
			FreeIDList(ids, nids);

			InsertError(responsebuild, 0);
		} else if (strcmp(endpoint, "UploadFile") == 0) {
			UploadToken* tok = RegisterUploadToken();
			cJSON_AddStringToObject(responsepayload, "upload_token", tok->tok);
			InsertError(responsebuild, 0);
		} else if (strcmp(endpoint, "JoinChannel") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* channel = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "channel"));
			if (!channel) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			int chtype = GetChannelTypeFromID(channel);
			if (chtype == -1 || !CanAccessChat(usr, channel)) {
				InsertError(responsebuild, 2);
				goto finishresp;
			}
			int n = 0;
			char** ids = CollectChannelMemberIDs(channel, chtype, &n);
			for (int i = 0; i < n; i++)
				PushJoinChannel(ids[i], usr->id, channel);
			FreeIDList(ids, n);
			InsertError(responsebuild, 0);
		} else if (strcmp(endpoint, "LeaveChannel") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* channel = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "channel"));
			if (!channel) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			int chtype = GetChannelTypeFromID(channel);
			if (chtype == -1 || !CanAccessChat(usr, channel)) {
				InsertError(responsebuild, 2);
				goto finishresp;
			}
			int n = 0;
			char** ids = CollectChannelMemberIDs(channel, chtype, &n);
			for (int i = 0; i < n; i++)
				PushLeftChannel(ids[i], usr->id, channel);
			FreeIDList(ids, n);
			InsertError(responsebuild, 0);
		} else if (strcmp(endpoint, "Typing") == 0) {
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* channel = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "channel"));
			if (!channel) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			int chtype = GetChannelTypeFromID(channel);
			if (chtype == -1 || !CanAccessChat(usr, channel)) {
				InsertError(responsebuild, 2);
				goto finishresp;
			}
			int n = 0;
			char** ids = CollectChannelMemberIDs(channel, chtype, &n);
			for (int i = 0; i < n; i++) {
				if (strcmp(ids[i], usr->id) == 0)
					continue;
				PushTyping(ids[i], usr->id, channel);
			}
			FreeIDList(ids, n);
			InsertError(responsebuild, 0);
		} else if (strcmp(endpoint, "ReactMessage") == 0) {
			// TODO get the channel this message is in, and secure via that
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* msg = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "message_id"));
			char* codepoint = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "emoji"));
			if (!(msg && codepoint)) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			InsertReactionForMessageID(msg, usr->id, codepoint);
		} else if (strcmp(endpoint, "UnreactMessage") == 0) {
			// TODO same as above TODO
			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			char* msg = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "message_id"));
			char* codepoint = cJSON_GetStringValue(
				cJSON_GetObjectItem(PayloadParsed, "emoji"));
			if (!(msg && codepoint)) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			RemoveReaction(msg, usr->id, codepoint);
		} else if (strcmp(endpoint, "SetStatus") == 0) {
			// TODO same as above TODO

			UserSession search;
			search.con = *con;
			UserSession* usrses = hashmap_get(UserSessionsByFD, &search);
			if (!usrses) {
				InsertError(responsebuild, 1);
				goto finishresp;
			}
			YampUser* usr = usrses->user;
			cJSON* statusobj = cJSON_GetObjectItem(PayloadParsed, "status");
			if (!statusobj) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			YampStatus* status = ParseStatusJSON(statusobj);
			if (!status) {
				InsertError(responsebuild, 3);
				goto finishresp;
			}
			FreeStatusObject(usr->status);
			usr->status = status;
			int c;
			char** related_ids = CollectRelatedUserIDs(usr->id, 1, &c);
			for (int i = 0; i < c; i++) {
				PushStatusUpdate(related_ids[i], usr->id, usr->status);
			}
			FreeStrList(related_ids, c);
			InsertError(responsebuild, 0);
		} else {
			// Invalid endpoint!?
			InsertError(responsebuild, 3);
		}
	} else {
		printf("no req november\n");
	}
finishresp:
	cJSON_Delete(WireParsed);
	cJSON_AddItemToObject(responsebuild, "response", responsepayload);
	char* resp = cJSON_PrintUnformatted(responsebuild);
	(*response) = resp;
	printf("%s\n", resp);
	cJSON_Delete(responsebuild);
	return 1;
}