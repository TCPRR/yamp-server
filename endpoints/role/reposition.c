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

int OnRepositionRoleEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
							 cJSON* responsebuild, Connection* con) {
	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;

	char* space =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "space"));
	char* role =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "role"));
	cJSON* idxj = cJSON_GetObjectItem(PayloadParsed, "index");
	if (!space || !role || !cJSON_IsNumber(idxj)) {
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
	int target = idxj->valueint;
	// can't move a role at or above you, nor move one up to or past you
	if (idx == 0 || idx >= top || target >= top) {
		return YAMP_FORBIDDEN;
	}
	int final_idx;
	if (!MoveRole(space, role, target, &final_idx)) {
		return YAMP_INTERNAL_ERROR;
	}
	cJSON_AddNumberToObject(responsepayload, "index", final_idx);
	return YAMP_OK;
}
__attribute__((constructor)) static void RegisterRepositionRoleEndpoint(void) {
	EndpointHandler h = {.endpoint = "RepositionRole",
						 .cb = OnRepositionRoleEndpoint,
						 .RequiresAuth = 1};
	RegisterEndpoint(&h);
}