#include "globals.h"
#include "handlers.h"
#include "helpers.h"
#include "hmap/hashmap.h"
#include "types.h"
#include <cjson/cJSON.h>
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
#include "config.h"
#include <unistd.h>
#include "http.h"
#include <arpa/inet.h>
#include <errors.h>

static const char* ErrorMessage(int code) {
	for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
		if (errors[i].code == code)
			return errors[i].msg;
	}
	return "Unknown error";
}

void InsertError(cJSON* resp, int error) {
	cJSON_AddBoolToObject(resp, "success", error == 0);

	cJSON* err = cJSON_CreateObject();
	cJSON_AddNumberToObject(err, "code", error);
	cJSON_AddStringToObject(err, "message", ErrorMessage(error));
	cJSON_AddItemToObject(resp, "error", err);
}

EndpointHandler* endpoints = NULL;
int nendpoints = 0;
void RegisterEndpoint(EndpointHandler* handler) {
	endpoints = realloc(endpoints, (nendpoints + 1) * sizeof(EndpointHandler));
	endpoints[nendpoints] = *handler;
	nendpoints++;
}
EndpointHandler* GetEndpointHandler(char* endpoint) {
	for (int i = 0; i < nendpoints; i++) {
		if (strcmp(endpoints[i].endpoint, endpoint) == 0) {
			return &endpoints[i];
		}
	}
	return NULL;
}
#define RL_COST 1000
#define RL_DRAIN_PER_SEC 2000
#define RL_MAX 40000

static int64_t NowMs(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}


static int RateLimited(Connection* con) {
	int64_t now = NowMs();
	if (!con->ratelimited) {
		con->ratelimited = now;
	}
	int64_t elapsed = now - con->LastEndpoint;
	con->LastEndpoint = now;

	int64_t level = con->ratelimited - elapsed * RL_DRAIN_PER_SEC / 1000;
	if (level < 0)
		level = 0;

	level += RL_COST;
	if (level > RL_MAX + RL_COST)
		level = RL_MAX + RL_COST;

	con->ratelimited = (int32_t)level;
	return level > RL_MAX;
}

int ProcessRequest(char* payload, char** response, int sockid,
				   Connection* con) {
	cJSON* WireParsed = cJSON_Parse(payload);
	if (!WireParsed) {
		printf("Failed parsing, probably a client error or the servers "
			   "socketing code is faulty\n");
		return 0;
	}
	cJSON* PayloadParsed = cJSON_GetObjectItem(WireParsed, "payload");
	if (!PayloadParsed) {
		printf("Failed to find the payload, a broken client?\n");
		return 0;
	}
	cJSON* responsebuild = cJSON_CreateObject();
	cJSON* responsepayload = cJSON_CreateObject();

	if (RateLimited(con)) {
		InsertError(responsebuild, 5);
		goto finishresp;
	}
	char* type = cJSON_GetStringValue(cJSON_GetObjectItem(WireParsed, "type"));
	if (!type) {
		// minimal response
		cJSON_AddStringToObject(responsebuild, "type", "response");
		cJSON* reqid = cJSON_GetObjectItem(WireParsed, "request_id");
		if (reqid) {
			cJSON_AddItemToObject(responsebuild, "request_id",
								  cJSON_Duplicate(reqid, cJSON_True));
		}
		InsertError(responsebuild, 3);
		goto finishresp;
	}
	if (strcmp(type, "request") == 0) {
		cJSON_AddStringToObject(responsebuild, "type", "response");
		cJSON* reqid = cJSON_GetObjectItem(WireParsed, "request_id");
		if (reqid) {
			cJSON_AddItemToObject(responsebuild, "request_id",
								  cJSON_Duplicate(reqid, cJSON_True));
		}
		char* endpoint =
			cJSON_GetStringValue(cJSON_GetObjectItem(WireParsed, "endpoint"));
		if (!endpoint) {
			InsertError(responsebuild, 3);
			goto finishresp;
		}
		EndpointHandler* handler = GetEndpointHandler(endpoint);
		if (handler) {
			if (handler->RequiresAuth) {
				UserSession* usrses = FindSessionByConnection(con);
				if (!usrses) {
					InsertError(responsebuild, 1);
					goto finishresp;
				}
			}
			InsertError(responsebuild,handler->cb(PayloadParsed,responsepayload,responsebuild,con));
		} else {
			InsertError(responsebuild, 18);
		}
	} else {
		// in the memory of this debugging line that served us so well
		// printf("no req november\n");
		InsertError(responsebuild,YAMP_MALFORMED_ENVELOPE);
	}
finishresp:
	cJSON_Delete(WireParsed);
	cJSON_AddItemToObject(responsebuild, "response", responsepayload);
	char* resp = cJSON_PrintUnformatted(responsebuild);
	(*response) = resp;
	printf("%s\n", resp);
	cJSON_Delete(responsebuild);
	return 1;
}