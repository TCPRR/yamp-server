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

int OnDenyFriendReq(cJSON* PayloadParsed, cJSON* responsepayload,
					cJSON* responsebuild, Connection* con) {

	char* sender =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "user"));
	if (!sender) {
        return YAMP_MALFORMED_REQUEST;
	}
	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;
	if (!AreFriends(sender, usr->id)) {
		int ok = DestroyFriendReq(sender, usr->id);
        return ok ? YAMP_OK : YAMP_INTERNAL_ERROR;
	} else {
		return YAMP_ALREADY_FRIENDS;
	}
}
__attribute__((constructor)) static void RegisterDenyFriendReqEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "DenyFriendReq", .cb = OnDenyFriendReq, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}