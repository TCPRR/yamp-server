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
#include <http.h>

int OnRevokeRoleEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
						 cJSON* responsebuild, Connection* con) {
	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;

	char* space =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "space"));
	char* role =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "role"));
	char* user =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "user"));
	if (!space || !role || !user) {
		return YAMP_MALFORMED_REQUEST;
	}

	int top;
	int err = GetRoleManageContext(usr->id, space, &top);
	if (err != YAMP_OK) {
		return err;
	}
	int idx;
	if (!GetRoleIdx(space, role, &idx)) {
		return YAMP_NO_SUCH_OBJECT;
	}
	if (idx == 0 || idx >= top) {
		return YAMP_FORBIDDEN;
	}
	if (!RevokeRole(role, space, user)) {
		return YAMP_NO_SUCH_OBJECT; // they didn't have it bro
	}
	return YAMP_OK;
}
__attribute__((constructor)) static void RegisterRevokeRoleEndpoint(void) {
	EndpointHandler h = {.endpoint = "RevokeRole",
						 .cb = OnRevokeRoleEndpoint,
						 .RequiresAuth = 1};
	RegisterEndpoint(&h);
}