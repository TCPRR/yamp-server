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

int OnDeleteRoleEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
						 cJSON* responsebuild, Connection* con) {
	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;

	char* space =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "space"));
	char* role =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "role"));
	if (!space || !role) {
		return YAMP_MALFORMED_REQUEST;
	}

	int top;
	int err = GetRoleManageContext(usr->id, space, &top);
	if (!err) {
		return err;
	}
	int idx;
	if (!GetRoleIdx(space, role, &idx)) {
		return YAMP_NO_SUCH_OBJECT;
	}
	if (idx == 0 || idx >= top) {
		return YAMP_FORBIDDEN;
	}
	if (!DeleteRole(space, role)) {
		return YAMP_INTERNAL_ERROR;
	}
	PushUpdatedRoles(space);
	return YAMP_OK;
}
__attribute__((constructor)) static void RegisterDeleteRoleEndpoint(void) {
	EndpointHandler h = {.endpoint = "DeleteRole",
						 .cb = OnDeleteRoleEndpoint,
						 .RequiresAuth = 1};
	RegisterEndpoint(&h);
}