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

int OnCreateChannel(cJSON* PayloadParsed, cJSON* responsepayload,
					cJSON* responsebuild, Connection* con) {

	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;
	char* space =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "space"));
	char* name =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "name"));
	cJSON* positem = cJSON_GetObjectItem(PayloadParsed, "position");
	cJSON* typeitem = cJSON_GetObjectItem(PayloadParsed, "type");
	cJSON* parentitem = cJSON_GetObjectItem(PayloadParsed, "parent");

	if (!space || !name) {
        return YAMP_MALFORMED_REQUEST;
	}
    YampPerms perms;
    int IsInSpace = GetUserPermsInSpace(usr->id, space, &perms);
    if(!IsInSpace || !(YAMP_HAS_PERM(perms,YAMP_PERM_MANAGE_CHANNELS))){
        return YAMP_FORBIDDEN;
    }

	// getstringval from cjson returns null when you give null, so this
	// would work if they didnt provide a parent too, as a root channel
	char* channelid = CreateSpaceChannel(
		space, name, typeitem->valueint, cJSON_GetStringValue(parentitem),
		(positem && !cJSON_IsNull(positem)) ? positem->valueint : -1);
	if (!channelid) {
        return YAMP_INTERNAL_ERROR;
	}
	YampChannel* ch = CreateChannelObjectFromID(channelid);
	cJSON* spacemembers = ListSpaceMembersJSONFromID(space);
	for (int i = 0; i < cJSON_GetArraySize(spacemembers); i++) {
		cJSON* user = cJSON_GetArrayItem(spacemembers, i);
		PushNewChannel(cJSON_GetObjectItem(user, "id")->valuestring, ch);
	}
	FreeChannelObject(ch);
	cJSON_Delete(spacemembers);
	free(channelid);
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterCreateChannelEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "CreateChannel", .cb = OnCreateChannel, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}