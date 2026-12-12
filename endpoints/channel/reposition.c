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

int OnRepositionChannel(cJSON* PayloadParsed, cJSON* responsepayload,
					cJSON* responsebuild, Connection* con) {
	UserSession* usrses = FindSessionByConnection(con);
	char* space =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "space"));
	char* id =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "channel_id"));
	cJSON* positem = cJSON_GetObjectItem(PayloadParsed, "position");

	if (!space || !id || !cJSON_IsNumber(positem)) {
		return YAMP_INTERNAL_ERROR;
	}

	int newpos = positem->valueint;
    YampPerms perms;
    int isInSpace = GetUserPermsInSpace(usrses->user->id, space, &perms);
    if(!YAMP_HAS_PERM(perms, YAMP_PERM_MANAGE_CHANNELS)){
        return YAMP_FORBIDDEN;
    }
	const char* getsql = "SELECT \"pos\" FROM \"channels\" "
						 "WHERE \"space\" = ? AND \"id\" = ?";

	sqlite3_stmt* stmt;
	if (sqlite3_prepare_v2(DB, getsql, -1, &stmt, NULL) != SQLITE_OK) {
		return YAMP_INTERNAL_ERROR;
	}

	sqlite3_bind_text(stmt, 1, space, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, id, -1, SQLITE_STATIC);

	if (sqlite3_step(stmt) != SQLITE_ROW) {
		sqlite3_finalize(stmt);
		return YAMP_INTERNAL_ERROR;
	}

	int oldpos = sqlite3_column_int(stmt, 0);
	sqlite3_finalize(stmt);

	if (oldpos == newpos) {
		return YAMP_MALFORMED_REQUEST;
	}
	const char* tempsql = "UPDATE \"channels\" SET \"pos\" = -1 "
						  "WHERE \"space\" = ? AND \"id\" = ?";

	if (sqlite3_prepare_v2(DB, tempsql, -1, &stmt, NULL) != SQLITE_OK) {
		return YAMP_INTERNAL_ERROR;
	}

	sqlite3_bind_text(stmt, 1, space, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, id, -1, SQLITE_STATIC);
	sqlite3_step(stmt);
	sqlite3_finalize(stmt);

	if (newpos < oldpos) {
		const char* sql = "UPDATE \"channels\" "
						  "SET \"pos\" = \"pos\" + 1 "
						  "WHERE \"space\" = ? "
						  "AND \"pos\" >= ? AND \"pos\" < ?";

		if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK) {
		return YAMP_INTERNAL_ERROR;
		}

		sqlite3_bind_text(stmt, 1, space, -1, SQLITE_STATIC);
		sqlite3_bind_int(stmt, 2, newpos);
		sqlite3_bind_int(stmt, 3, oldpos);
	} else {
		const char* sql = "UPDATE \"channels\" "
						  "SET \"pos\" = \"pos\" - 1 "
						  "WHERE \"space\" = ? "
						  "AND \"pos\" > ? AND \"pos\" <= ?";

		if (sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL) != SQLITE_OK) {
		return YAMP_INTERNAL_ERROR;
		}

		sqlite3_bind_text(stmt, 1, space, -1, SQLITE_STATIC);
		sqlite3_bind_int(stmt, 2, oldpos);
		sqlite3_bind_int(stmt, 3, newpos);
	}

	sqlite3_step(stmt);
	sqlite3_finalize(stmt);

	const char* setsql = "UPDATE \"channels\" SET \"pos\" = ? "
						 "WHERE \"space\" = ? AND \"id\" = ?";

	if (sqlite3_prepare_v2(DB, setsql, -1, &stmt, NULL) != SQLITE_OK) {
		return YAMP_INTERNAL_ERROR;
	}

	sqlite3_bind_int(stmt, 1, newpos);
	sqlite3_bind_text(stmt, 2, space, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, id, -1, SQLITE_STATIC);

	sqlite3_step(stmt);
	sqlite3_finalize(stmt);

	return YAMP_OK;
}
__attribute__((constructor)) static void RegisterRepositionChannelEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "RepositionChannel", .cb = OnRepositionChannel, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}