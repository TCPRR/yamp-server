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

int OnSetStatusEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
						cJSON* responsebuild, Connection* con) {
	// TODO same as above TODO
	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;
	cJSON* statusobj = cJSON_GetObjectItem(PayloadParsed, "status");
	if (!statusobj) {
		return YAMP_MALFORMED_REQUEST;
	}
	YampStatus* status = ParseStatusJSON(statusobj);
	if (!status) {
		return YAMP_MALFORMED_REQUEST;
	}
	FreeStatusObject(usr->status);
	usr->status = status;
	int c;
	char** related_ids = CollectRelatedUserIDs(usr->id, 1, &c);
	for (int i = 0; i < c; i++) {
		PushStatusUpdate(related_ids[i], usr->id, usr->status);
	}
	FreeStrList(related_ids, c);
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterSetStatusEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "SetStatus", .cb = OnSetStatusEndpoint, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}