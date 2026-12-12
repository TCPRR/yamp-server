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

int OnEditGCEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
					 cJSON* responsebuild, Connection* con) {

	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;
	cJSON* new_name_j = cJSON_GetObjectItem(PayloadParsed, "name");
	cJSON* new_icon_j = cJSON_GetObjectItem(PayloadParsed, "icon");
	char* new_name = cJSON_GetStringValue(new_name_j);
	char* new_icon = cJSON_GetStringValue(new_icon_j);
	char* gcid = cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "gc"));
	if (!gcid) {
        return YAMP_MALFORMED_REQUEST;
	}
	YampChannel* gc;
	gc = CreateChannelObjectFromID(gcid);
	if (!gc || gc->type != YAMP_GC) {
		return YAMP_FORBIDDEN; // Return forbidden so they cannot probe if GCs exist
	}
	if (new_name_j) {
		if (cJSON_IsNull(new_name_j)) {
			gc->name = NULL;
		} else {
			gc->name = dup0(new_name);
		}
	}
	if (new_icon_j) {
		if (cJSON_IsNull(new_icon_j)) {
			gc->icon = NULL;
		} else {
			gc->icon = dup0(new_icon);
		}
	}
	if (IsInGC(usr->id, gcid)) {
		UpdateGC(gc);
		YampUser** members;
		int n = ListGCMembersObjectsFromID(gcid, &members);
		for (int i = 0; i < n; i++) {
			PushChannelUpdated(members[i]->id, gc);
		}
		FreeUserArray(members, n);
        return YAMP_OK;
	} else {
		return YAMP_FORBIDDEN;
	}
	FreeChannelObject(gc);
}
__attribute__((constructor)) static void RegisterEditGCEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "GC_Edit", .cb = OnEditGCEndpoint, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}