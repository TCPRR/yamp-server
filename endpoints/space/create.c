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

int OnCreateSpace(cJSON* PayloadParsed, cJSON* responsepayload,
				  cJSON* responsebuild, Connection* con) {
	UserSession* usrses = FindSessionByConnection(con);
	if (!usrses)
		return YAMP_INTERNAL_ERROR;
	YampUser* usr = usrses->user;

	const char* name =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "name"));
	const char* display_name = cJSON_GetStringValue(
		cJSON_GetObjectItem(PayloadParsed, "display_name"));
	cJSON* descriptionp = cJSON_GetObjectItem(PayloadParsed, "description");
	cJSON* iconp = cJSON_GetObjectItem(PayloadParsed, "icon");
	cJSON* bannerp = cJSON_GetObjectItem(PayloadParsed, "banner");
	cJSON* typep = cJSON_GetObjectItem(PayloadParsed, "space_type");

	if (!name || !display_name)
		return YAMP_MALFORMED_REQUEST;
	if ((descriptionp && !cJSON_IsString(descriptionp)) ||
		(iconp && !cJSON_IsString(iconp)) ||
		(bannerp && !cJSON_IsString(bannerp)))
		return YAMP_MALFORMED_REQUEST;
	int type = 0;
	if (typep) {
		if (!cJSON_IsNumber(typep))
			return YAMP_MALFORMED_REQUEST;
		type = typep->valueint;
	}
	if (IsSpaceNameExisting(name))
		return YAMP_MALFORMED_REQUEST;

	char* id = NULL;
	if (!GenerateID(&id))
		return YAMP_INTERNAL_ERROR;

	int err = YAMP_INTERNAL_ERROR;
	sqlite3_stmt* stmt = NULL;

	if (sqlite3_exec(DB, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) {
		free(id);
		return YAMP_INTERNAL_ERROR;
	}

	if (sqlite3_prepare_v2(
			DB,
			"INSERT INTO \"spaces\" (\"id\",\"name\",\"display_name\","
			"\"type\",\"description\",\"icon\",\"banner\",\"owner\") "
			"VALUES (?,?,?,?,?,?,?,?)",
			-1, &stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(stmt, 1, id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, name, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 3, display_name, -1, SQLITE_STATIC);
	sqlite3_bind_int(stmt, 4, type);
	sqlite3_bind_text(stmt, 5, descriptionp ? descriptionp->valuestring : "",
					  -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 6, iconp ? iconp->valuestring : "", -1,
					  SQLITE_STATIC);
	sqlite3_bind_text(stmt, 7, bannerp ? bannerp->valuestring : "", -1,
					  SQLITE_STATIC);
	sqlite3_bind_text(stmt, 8, usr->id, -1, SQLITE_STATIC);
	int rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	stmt = NULL;
	if (rc != SQLITE_DONE)
		goto fail;

	if (sqlite3_prepare_v2(
			DB,
			"INSERT INTO \"user-space\" (\"user-id\",\"space-id\",\"pos\") "
			"VALUES (?1, ?2, COALESCE((SELECT MAX(\"pos\")+1 FROM "
			"\"user-space\" WHERE \"user-id\" = ?1), 0))",
			-1, &stmt, NULL) != SQLITE_OK)
		goto fail;
	sqlite3_bind_text(stmt, 1, usr->id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, id, -1, SQLITE_STATIC);
	rc = sqlite3_step(stmt);
	sqlite3_finalize(stmt);
	stmt = NULL;
	if (rc != SQLITE_DONE)
		goto fail;

	if (!CreateRole(id, 0, "Base Role", "base", YAMP_PERMS_MEMBER_DEFAULT))
		goto fail;

	if (sqlite3_exec(DB, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
		goto fail;

	char* channel_id =
		CreateSpaceChannel(id, "general", YAMP_SPACE_TEXT, NULL, 0);
	if (!channel_id) {
		fprintf(stderr, "CreateSpace: default channel failed for %s\n", id);
		free(id);
		return YAMP_OBJECT_ALREADY_EXISTS;
	}
	free(channel_id);

	PushNewSpace(usr->id, id);
	free(id);
	return YAMP_OK;

fail:
	sqlite3_finalize(stmt);
	sqlite3_exec(DB, "ROLLBACK", NULL, NULL, NULL);
	free(id);
	return err;
}
__attribute__((constructor)) static void RegisterCreateSpaceEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "CreateSpace", .cb = OnCreateSpace, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}