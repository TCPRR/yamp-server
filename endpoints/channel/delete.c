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

int OnDeleteChannel(cJSON* PayloadParsed, cJSON* responsepayload,
					cJSON* responsebuild, Connection* con) {

	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;
	char* channel =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "channel"));
	char* space_id = GetSpaceFromChannelID(channel);
    YampPerms perms;
    int isInSpace = GetUserPermsInSpace(usr->id, space_id, &perms);
	if (isInSpace && YAMP_HAS_PERM(perms, YAMP_PERM_MANAGE_CHANNELS)) {
		DeleteSpaceChannel(space_id, channel);
	} else {
		return YAMP_FORBIDDEN;
	}
	free(space_id);
	return YAMP_OK;
}
__attribute__((constructor)) static void RegisterDeleteChannelEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "DeleteChannel", .cb = OnDeleteChannel, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}