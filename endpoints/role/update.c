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

int OnUpdateRoleEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
						 cJSON* responsebuild, Connection* con) {
	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;

	char* space =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "space"));
	char* role =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "role"));
	char* name =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "name"));
	char* permstr =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "perms"));
	cJSON* idxj = cJSON_GetObjectItem(PayloadParsed, "index");
	if (idxj && !cJSON_IsNumber(idxj)) {
		return YAMP_MALFORMED_REQUEST;
	}

	if (!space || !role) {
		return YAMP_MALFORMED_REQUEST;
	}
	if (name && strlen(name) > 64) {
		return YAMP_FIELD_TOO_LONG;
	}

	int top;
	int err = GetRoleManageContext(usr->id, space, &top);
	if (!err) {
		return YAMP_INTERNAL_ERROR;
	}
	int idx;
	if (!GetRoleIdx(space, role, &idx)) {
		return YAMP_NO_SUCH_OBJECT;
	}
	if (top < idx) {
		return YAMP_FORBIDDEN;
	}

	YampPerms perms = 0;
	if (permstr) {
		perms = (YampPerms)strtoull(permstr, NULL, 10);
		YampPerms mine;
		if (!GetUserPermsInSpace(usr->id, space, &mine))
			return YAMP_INTERNAL_ERROR;
		if (!(mine & YAMP_PERM_ADMINISTRATOR) && (perms & ~mine))
			return YAMP_FORBIDDEN;
	}
	if (!UpdateRole(space, role, name, permstr != NULL, perms)) {
		return YAMP_INTERNAL_ERROR;
	}
	if (idxj) {
		int top;
		int err = GetRoleManageContext(usr->id, space, &top);
		if (!err) {
			return err;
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
	}
	PushUpdatedRoles(space);
	return YAMP_OK;
}
__attribute__((constructor)) static void RegisterUpdateRoleEndpoint(void) {
	EndpointHandler h = {.endpoint = "UpdateRole",
						 .cb = OnUpdateRoleEndpoint,
						 .RequiresAuth = 1};
	RegisterEndpoint(&h);
}