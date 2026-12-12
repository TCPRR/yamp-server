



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

int OnGetChannels(cJSON* PayloadParsed, cJSON* responsepayload,
					 cJSON* responsebuild, Connection* con) {

	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;
	char* guild =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "space"));
	if (!guild) {
		return YAMP_FORBIDDEN;
	}
	if (!IsInSpaceViaUserID(usr->id, guild)) {
		return YAMP_FORBIDDEN;
	}
	cJSON* channels;
	CreateChannelsListJSONFromID(guild, NULL, &channels);
	cJSON_AddItemToObject(responsepayload, "channels", channels);
	return YAMP_OK;
}
__attribute__((constructor)) static void RegisterOnGetChannels(void) {
	EndpointHandler h = {
		.endpoint = "GetChannels", .cb = OnGetChannels, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}