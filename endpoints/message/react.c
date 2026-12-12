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

int OnReactMessage(cJSON* PayloadParsed, cJSON* responsepayload,
				   cJSON* responsebuild, Connection* con) {

	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;
	char* msg =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "message_id"));
	char* codepoint =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "emoji"));
	if (!(msg && codepoint)) {
        return YAMP_MALFORMED_REQUEST;
	}
	InsertReactionForMessageID(msg, usr->id, codepoint);
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterReactMessage(void) {
	EndpointHandler h = {
		.endpoint = "ReactMessage", .cb = OnReactMessage, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}