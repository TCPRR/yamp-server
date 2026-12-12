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

int OnJoinSpaceInv(cJSON* PayloadParsed, cJSON* responsepayload,
				   cJSON* responsebuild, Connection* con) {

	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;

	char* code =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "code"));
	if (!code || strlen(code) != 8) {
        return YAMP_MALFORMED_REQUEST;
	}

	char* space_id = NULL;
	int err = JoinSpaceViaInvite(usr->id, code, &space_id);
	if (err) {
		return err;
	}

	cJSON* details = CreateSpaceJSONFromID(space_id);
	if (details)
		cJSON_AddItemToObject(responsepayload, "space", details);
	PushNewSpace(usr->id, space_id);
	free(space_id);
	return YAMP_OK;
}
__attribute__((constructor)) static void RegisterJoinSpaceInviteEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "JoinSpace", .cb = OnJoinSpaceInv, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}