#include <types.h>
#include <cjson/cJSON.h>
#include <sqlite3.h>
#include <globals.h>
#include <stdlib.h>
#include <string.h>
#include <handlers.h>
#include <request.h>
#include <helpers.h>

int OnLoginEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
					cJSON* responsebuild, Connection* con) {
	char* email =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "email"));
	char* passwd =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "password"));
	char* device =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "device"));
	int device_type =
		cJSON_GetNumberValue(cJSON_GetObjectItem(PayloadParsed, "device_type"));

	if (!(email && passwd)) {
        return 3;
	}
	char hashedPassword[65];
	sha256_hex(passwd, hashedPassword);
	const char* sql = "SELECT id FROM users WHERE email "
					  "= ? AND password = ?";
	sqlite3_stmt* stmt;
	sqlite3_prepare_v2(DB, sql, -1, &stmt, NULL);
	sqlite3_bind_text(stmt, 1, email, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt, 2, hashedPassword, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt) != SQLITE_ROW) {
		sqlite3_finalize(stmt);
        return 10;
	}
	char* user_id = dup0((char*)sqlite3_column_text(stmt, 0));
	sqlite3_finalize(stmt);

	sqlite3_stmt* stmt2;
	char token[257];
	GenerateToken_Inline(token);
	char tokenhash[65];
	sha256_hex(token, tokenhash);
	const char* token_sql =
		"INSERT INTO \"sessions\" (\"user-id\", \"device\", "
		"\"device-type\", \"token\") VALUES (?, ?, ?, ?)";
	sqlite3_prepare_v2(DB, token_sql, -1, &stmt2, NULL);
	sqlite3_bind_text(stmt2, 1, user_id, -1, SQLITE_STATIC);
	sqlite3_bind_text(stmt2, 2, device, -1, SQLITE_STATIC);
	sqlite3_bind_int(stmt2, 3, device_type);
	sqlite3_bind_text(stmt2, 4, tokenhash, -1, SQLITE_STATIC);
	if (sqlite3_step(stmt2) != SQLITE_DONE) {
		free(user_id);
		sqlite3_finalize(stmt);
        return 6;
	}
	cJSON_AddStringToObject(responsepayload, "token", token);
	free(user_id);
    return 0;
}
__attribute__((constructor)) static void RegisterLoginEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "login", .cb = OnLoginEndpoint, .RequiresAuth = 0};
	RegisterEndpoint(&h);
}