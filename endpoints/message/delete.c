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

int OnDeleteMessage(cJSON* PayloadParsed, cJSON* responsepayload,
					cJSON* responsebuild, Connection* con) {

	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;
	char* message =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "message_id"));
	if (!message) {
		return YAMP_NOT_OWNED_BY_USER;
	}
	YampMessage* msg = CreateMessageTypeFromID(message);
	if (!msg) {
		return YAMP_NOT_OWNED_BY_USER;
	}
	if (strcmp(msg->author->id, usr->id) != 0) {
		FreeMessageObject(msg);
		return YAMP_NOT_OWNED_BY_USER;
	}
	if (!DeleteMessage(message)) {
		FreeMessageObject(msg);
		return YAMP_INTERNAL_ERROR;
	}

	int chtype = GetChannelTypeFromID(msg->channel);
	int n = 0;
	char** ids = CollectChannelMemberIDs(msg->channel, chtype, &n);
	for (int i = 0; i < n; i++)
		PushMessageDeleted(ids[i], msg->id);
	FreeIDList(ids, n);

	FreeMessageObject(msg);
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterDeleteMsgEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "DeleteMessage", .cb = OnDeleteMessage, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}