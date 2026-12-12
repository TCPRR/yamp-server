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

int OnStartDMEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
					  cJSON* responsebuild, Connection* con) {
	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;
	char* recipient =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "recipient"));
	if (!recipient) {
        return YAMP_MALFORMED_REQUEST;
	}
	if (strcmp(recipient, usr->id) == 0) {
        return YAMP_OBJECT_ALREADY_EXISTS;
	}

	YampUser* target = NULL;
	if (!CreateUserObjectFromID(recipient, &target)) {
		return YAMP_NO_SUCH_OBJECT;
	}
	FreeUserObject(target);

	if (!HasDMs(usr->id, recipient)) {
		char* id = CreateDM(usr->id, recipient);
		if (!id) {
            return YAMP_INTERNAL_ERROR;
		}
		YampChannel* ch = CreateChannelObjectFromID(id);
		free(id);
		if (ch) {
			PushNewChannel(usr->id, ch);
			PushNewChannel(recipient, ch);
			FreeChannelObject(ch);
		}
	}
	return YAMP_OK;
}

__attribute__((constructor)) static void RegisterStartDMEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "StartDM", .cb = OnStartDMEndpoint, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}