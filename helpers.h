#pragma once
#include "glib.h"
#include "types.h"
#include <cjson/cJSON.h>
cJSON* cJSON_AddNullableStringToObject(cJSON* obj, char* key, char* str);
uint64_t hmap_username_hash(const void *item, uint64_t seed0, uint64_t seed1);
int hmap_username_compare(const void *a, const void *b, void *udata);
void hmap_username_free(void *item);
uint64_t hmap_userid_hash(const void *item, uint64_t seed0, uint64_t seed1);
int hmap_userid_compare(const void *a, const void *b, void *udata);
void hmap_userid_free(void *item);
uint64_t hmap_session_hash(const void* item, uint64_t seed0, uint64_t seed1);
int hmap_session_compare(const void* a, const void* b, void* udata);
void sha256_hex(const char *input, char *output_hex);

char* dup0(const char* s);

char* MakeDMChannel(const char* a, const char* b);
UserSession* FindSessionByFD(int fd);
UserSession* FindSessionByConnection(Connection* con);
YampUser* FindUserByFD(int fd);
YampUser* FindUserByID(const char* id);
void hmap_session_free(void* item);
char** CollectRelatedUserIDs(const char* selfid, int includeSelf, int* count);
void FreeStrList(char** arr, int cnt);
char** CollectChannelMemberIDs(const char* channel, int chtype,
									  int* count);
void FreeIDList(char** list, int n);

FieldState ReadNullableString(const cJSON* obj, const char* key,
									 const char** out);
FieldState ReadNullableInt(const cJSON* obj, const char* key, int* out);