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

int OnUploadFileEndpoint(cJSON* PayloadParsed, cJSON* responsepayload,
						 cJSON* responsebuild, Connection* con) {
	UploadToken* tok = RegisterUploadToken();
	cJSON_AddStringToObject(responsepayload, "upload_token", tok->tok);
    return 0;
}
__attribute__((constructor)) static void RegisterUploadFileEndpoint(void) {
	EndpointHandler h = {.endpoint = "UploadFile",
						 .cb = OnUploadFileEndpoint,
						 .RequiresAuth = 1};
	RegisterEndpoint(&h);
}