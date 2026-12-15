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

int OnCreateRoleEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
						 cJSON* responsebuild, Connection* con) {
	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;

	char* space =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "space"));
	char* name =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "name"));
	char* permstr =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "perms"));
	cJSON* idxj = cJSON_GetObjectItem(PayloadParsed, "index");
	if (!space || !name) {
		return YAMP_MALFORMED_REQUEST;
	}
	if (strlen(name) > 64) {
		return YAMP_FIELD_TOO_LONG;
	}

	int top;
	int err = GetRoleManageContext(usr->id, space, &top);
	if (!err) {
		return YAMP_FORBIDDEN;
	}

	YampPerms perms = permstr ? (YampPerms)strtoull(permstr, NULL, 10) : 0;
	YampPerms mine;
	GetUserPermsInSpace(usr->id, space, &mine);
	if (perms & ~mine) {
		return YAMP_FORBIDDEN;
	}

	int idx = cJSON_IsNumber(idxj) ? idxj->valueint : -1;
	if (idx == 0) {
		return YAMP_MALFORMED_REQUEST; // 0 is the base role
	}
	if (top < 0) { // keep the base role safe
		return YAMP_FORBIDDEN;
	}
	if (top != INT_MAX && (idx == -1 || idx > top)) {
		idx = top; // lands just below the callers top role
	}

	char id[13];
	if (!GenerateID_Inline(id)) {
		return YAMP_INTERNAL_ERROR;
	}
	if (!CreateRole(space, idx, name, id, perms)) {
		return YAMP_INTERNAL_ERROR;
	}
	PushUpdatedRoles(space);
	cJSON_AddStringToObject(responsepayload, "id", id);
	return YAMP_OK;
}
__attribute__((constructor)) static void RegisterCreateRoleEndpoint(void) {
	EndpointHandler h = {.endpoint = "CreateRole",
						 .cb = OnCreateRoleEndpoint,
						 .RequiresAuth = 1};
	RegisterEndpoint(&h);
}