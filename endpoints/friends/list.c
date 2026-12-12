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

int OnListFriendsEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
						  cJSON* responsebuild, Connection* con) {
	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;

	if (usr->username) {
		cJSON* tmp = CreateFriendsListJSONFromUserID(usr->id);
		if (tmp)
			cJSON_AddItemToObject(responsepayload, "friends", tmp);
	}
    return YAMP_OK;
}
__attribute__((constructor)) static void RegisterListFriendsEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "ListFriends", .cb = OnListFriendsEndpoint, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}