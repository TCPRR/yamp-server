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

int OnRegisterEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
					   cJSON* responsebuild, Connection* con) {
	if (time(NULL) - con->LastRegistration < 300) {
        return YAMP_RATELIMITED;
	}

	char* email =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "email"));
	char* name =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "username"));
	char* passwd =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "password"));
	char* device =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "device"));
	int device_type =
		cJSON_GetNumberValue(cJSON_GetObjectItem(PayloadParsed, "device_type"));

	if (!(email && passwd && device && name)) {
        return YAMP_MALFORMED_REQUEST;
	}
	char* user_id = RegisterUserAccount(email, name, passwd);
	if (!user_id) {
		return YAMP_MALFORMED_REQUEST;
	}

	char token[257];
	GenerateToken_Inline(token);
	char tokenhash[65];
	sha256_hex(token, tokenhash);
	const char* token_sql =
		"INSERT INTO \"sessions\" (\"user-id\", \"device\", "
		"\"device-type\", \"token\") VALUES (?, ?, ?, ?)";
	sqlite3_stmt* stmt2;
	sqlite3_prepare_v2(DB, token_sql, -1, &stmt2, NULL);
	sqlite3_bind_text(stmt2, 1, user_id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt2, 2, device, -1, SQLITE_STATIC);
	sqlite3_bind_int(stmt2, 3, device_type);
	sqlite3_bind_text(stmt2, 4, tokenhash, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt2) != SQLITE_DONE) {
		free(user_id);
		sqlite3_finalize(stmt2);
        return YAMP_INTERNAL_ERROR;
	}
	free(user_id);

	cJSON_AddStringToObject(responsepayload, "token", token);

	con->LastRegistration = time(NULL);
    return YAMP_OK;
}
// funky name
__attribute__((constructor)) static void RegisterRegisterEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "register", .cb = OnRegisterEndpoint, .RequiresAuth = 0};
	RegisterEndpoint(&h);
}