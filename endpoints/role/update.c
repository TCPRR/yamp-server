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
	if (!space || !role) {
		return YAMP_MALFORMED_REQUEST;
	}
	if (name && strlen(name) > 64) {
		return YAMP_FIELD_TOO_LONG;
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
	// the base role (idx 0) is editable, but only by someone above it WITH permissions to manage roles
	if (idx >= top) {
		return YAMP_FORBIDDEN;
	}

	YampPerms perms = 0;
	if (permstr) {
		perms = (YampPerms)strtoull(permstr, NULL, 10);
		YampPerms mine;
		GetUserPermsInSpace(usr->id, space, &mine);
		if (perms & ~mine) {
			return YAMP_FORBIDDEN;
		}
	}
	if (!UpdateRole(space, role, name, permstr != NULL, perms)) {
		return YAMP_INTERNAL_ERROR;
	}
	return YAMP_OK;
}
__attribute__((constructor)) static void RegisterUpdateRoleEndpoint(void) {
	EndpointHandler h = {.endpoint = "UpdateRole",
						 .cb = OnUpdateRoleEndpoint,
						 .RequiresAuth = 1};
	RegisterEndpoint(&h);
}