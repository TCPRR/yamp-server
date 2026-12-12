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

int OnCreateGCEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
					   cJSON* responsebuild, Connection* con) {
	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;
	cJSON* initial_members = cJSON_GetObjectItem(PayloadParsed, "members");
	if (!initial_members) {
        return YAMP_MALFORMED_REQUEST;
	}
	YampUser** parsed_initmem =
		malloc(cJSON_GetArraySize(initial_members) * sizeof(YampUser*));
	int validusers = 0;
	for (int i = 0; i < cJSON_GetArraySize(initial_members); i++) {
		YampUser* usr;
		if (CreateUserObjectFromID(
				cJSON_GetArrayItem(initial_members, i)->valuestring, &usr)) {
			parsed_initmem[i] = usr;
			validusers++;
		}
	}
	if (validusers - 1 > config.gc_member_limit) {
		FreeUserArray(parsed_initmem, validusers);
		return YAMP_GROUP_FULL;
	}
	char* id = CreateGC(usr, validusers, parsed_initmem);
	YampChannel* gc = CreateChannelObjectFromID(id);
	for (int i = 0; i < validusers; i++) {
		PushNewChannel(parsed_initmem[i]->id, gc);
	}
	PushNewChannel(usr->id, gc);
	FreeUserArray(parsed_initmem, validusers);
	FreeChannelObject(gc);
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterCreateGCEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "CreateGC", .cb = OnCreateGCEndpoint, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}