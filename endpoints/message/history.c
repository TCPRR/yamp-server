#include <types.h>
#include <cjson/cJSON.h>
#include <sqlite3.h>
#include <globals.h>
#include <stdlib.h>
#include <string.h>
#include <handlers.h>
#include <request.h>
#include <helpers.h>
#include <errors.h>
#include <config.h>

int OnMessageHistory(cJSON* PayloadParsed, cJSON* responsepayload,
					 cJSON* responsebuild, Connection* con) {

	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;

	const char* where = cJSON_GetStringValue(
		cJSON_GetObjectItemCaseSensitive(PayloadParsed, "channel"));
	if (!where) {
        return YAMP_MALFORMED_REQUEST;
	}

	if (!IsInChannelID(usr, where)) {
        return YAMP_FORBIDDEN;
	}
	int chtype = GetChannelTypeFromID(where);
	if (YAMP_IS_SPACE_TYPE(chtype)) {
		char* chspace = GetSpaceFromChannelID(where);
		YampPerms perms;
		// ignore the result of the following func, membership is
		// checked prior to this at IsInChannelID
		GetUserPermsInSpace(usr->id, chspace, &perms);
		free(chspace);
		if (!YAMP_HAS_PERM(perms, YAMP_PERM_READ_HISTORY)) {
			return YAMP_FORBIDDEN;
		}
	}

	int limit = HISTORY_DEFAULT_LIMIT;
	cJSON* jlimit = cJSON_GetObjectItemCaseSensitive(PayloadParsed, "limit");
	if (jlimit) {
		if (!cJSON_IsNumber(jlimit)) {
            return YAMP_MALFORMED_REQUEST;
		}
		limit = jlimit->valueint;
		if (limit < 1)
			limit = 1;
		if (limit > HISTORY_MAX_LIMIT)
			limit = HISTORY_MAX_LIMIT;
	}
	const char* before = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(
		PayloadParsed, "before")); // null is newest

	cJSON* messages = GetMessageHistoryPage(where, before, limit + 1);
	if (!messages) {
        return YAMP_INTERNAL_ERROR;
	}

	bool has_more = cJSON_GetArraySize(messages) > limit;
	if (has_more)
		cJSON_DeleteItemFromArray(messages, 0);

	if (!cJSON_AddItemToObject(responsepayload, "messages", messages)) {
		cJSON_Delete(messages);
        return YAMP_INTERNAL_ERROR;
	}
	cJSON_AddBoolToObject(responsepayload, "has_more", has_more);
	return YAMP_OK;
}
__attribute__((constructor)) static void RegisterMsgHistory(void) {
	EndpointHandler h = {.endpoint = "GetMessageHistory",
						 .cb = OnMessageHistory,
						 .RequiresAuth = 1};
	RegisterEndpoint(&h);
}