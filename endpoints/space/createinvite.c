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

int OnCreateSpaceInviteEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
								cJSON* responsebuild, Connection* con) {

	char* space =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "space"));
	if(!space)
    	return YAMP_MALFORMED_REQUEST;
	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;
	if (IsInSpaceViaUserID(usr->id, space)) {
		int uses =
			cJSON_GetNumberValue(cJSON_GetObjectItem(PayloadParsed, "uses"));
		if (uses < 0 || uses > 320) {
            return YAMP_MALFORMED_REQUEST;
		}
		char* code = CreateSpaceInvite(space, uses);
		if (code) {
			cJSON_AddStringToObject(responsepayload, "invite_code", code);
		} else {
			return YAMP_INTERNAL_ERROR;
		}
		return YAMP_OK;
	} else {
		return YAMP_FORBIDDEN;
	}
}
__attribute__((constructor)) static void
RegisterCreateSpaceInviteEndpoint(void) {
	EndpointHandler h = {.endpoint = "CreateSpaceInvite",
						 .cb = OnCreateSpaceInviteEndpoint,
						 .RequiresAuth = 1};
	RegisterEndpoint(&h);
}