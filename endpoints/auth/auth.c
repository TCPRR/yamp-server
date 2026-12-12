#include <types.h>
#include <cjson/cJSON.h>
#include <sqlite3.h>
#include <globals.h>
#include <stdlib.h>
#include <string.h>
#include <handlers.h>
#include <request.h>
#include <helpers.h>

int OnAuthEndpoint(cJSON* PayloadParsed, cJSON* responsepayload, cJSON* responsebuild,
	   Connection* con) {
	char* token =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "token"));
	if (!(token)) {
        return 3;
	}
	char tokenhash[65];
	sha256_hex(token, tokenhash);
	const char* tsql = "SELECT \"user-id\", \"device\", \"device-type\" "
					   "FROM \"sessions\" WHERE \"token\" = ?";
	sqlite3_stmt* tstmt;
	sqlite3_prepare_v2(DB, tsql, -1, &tstmt, NULL);
	sqlite3_bind_text(tstmt, 1, tokenhash, -1, SQLITE_STATIC);
	if (sqlite3_step(tstmt) != SQLITE_ROW) {
		sqlite3_finalize(tstmt);
        return 1;
	}
	char user_id[17];
	snprintf(user_id, sizeof(user_id), "%s",
			 (const char*)sqlite3_column_text(tstmt, 0));
	const unsigned char* dev_col = sqlite3_column_text(tstmt, 1);
	char* session_device = strdup(dev_col ? (const char*)dev_col : "Unknown");
	int session_device_type = sqlite3_column_int(tstmt, 2);
	sqlite3_finalize(tstmt);

	const char* sql = "SELECT name, display_name, id FROM users WHERE id = ?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, user_id, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) == SQLITE_ROW) {
		YampUser* user_query_result = FindUserByID(user_id);
		YampUser* newUser;
		if (user_query_result && user_query_result->sessions) { // Extra session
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

			hashmap_set(UserSessionsByFD, &newSession);
		} else {
			newUser = malloc(sizeof(YampUser));
			*newUser = (YampUser){0};
			newUser->username =
				strdup((const char*)sqlite3_column_text(stmt, 0));
			newUser->displayname =
				strdup((const char*)sqlite3_column_text(stmt, 1));
			strncpy(newUser->id, (const char*)sqlite3_column_text(stmt, 2), 17);
			// newUser->con = *con;
			newUser->status = CreateOnlineStatus();


			UserSession* newSession = malloc(sizeof(UserSession));
			*newSession = (UserSession){0};
			newSession->con = *con;
			newSession->user = newUser;
			newSession->token = strdup(token);
			newSession->device = strdup(session_device);
			newSession->device_type = session_device_type;
			newSession->prev = NULL;
			newSession->next = NULL;

			newUser->sessions = newSession;
			hashmap_set(UserSessionsByFD, &newSession);
			hashmap_set(UsersByName, &newUser);
			hashmap_set(UsersByID, &newUser);
		}

		char** usrlist = NULL;
		int nusrlist = 0;
		cJSON* spaces = CreateSpacesListJSONFromID(newUser->id);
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
		cJSON* incfq = cJSON_AddArrayToObject(responsepayload, "incoming_fq");
		cJSON* outfq = cJSON_AddArrayToObject(responsepayload, "outgoing_fq");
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
			cJSON_AddStringToObject(responsepayload, respoverrides[i].key,
									respoverrides[i].val);
		}
		return 0;
	} else {
		return 3;
	}
	sqlite3_finalize(stmt);
}	
__attribute__((constructor)) static void RegisterAuthEndpoint(void) {           
		EndpointHandler h = {.endpoint = "auth", .cb = OnAuthEndpoint,           
							 .RequiresAuth = 0}; // it IS THE FUNCTION THAT AUTHS BRO                    
		RegisterEndpoint(&h);                                             
}