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

int OnSendMessage(cJSON* PayloadParsed, cJSON* responsepayload,
				  cJSON* responsebuild, Connection* con) {

	char* content =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "content"));
	if (!content) {
		return YAMP_MALFORMED_REQUEST;
	}
	UserSession* usrses = FindSessionByConnection(con);
	YampUser* usr = usrses->user;
	char* fromWho = usr->id;
	char* where =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "channel"));
	char* reply =
		cJSON_GetStringValue(cJSON_GetObjectItem(PayloadParsed, "reply_id"));
	int nonce =
		cJSON_GetNumberValue(cJSON_GetObjectItem(PayloadParsed, "nonce"));
	int mention_reply =
		cJSON_IsTrue(cJSON_GetObjectItem(PayloadParsed, "mention_reply"));
	cJSON* attachments = cJSON_GetObjectItem(PayloadParsed, "attachments");
	if (!where) {
		return YAMP_MALFORMED_REQUEST;
	}
	if (!IsInChannelID(usr, where)) {
		return YAMP_FORBIDDEN;
	}
	int chtype = GetChannelTypeFromID(where);
	if (chtype == -1) {
		// missing channel
		return YAMP_FORBIDDEN;
	}
	if (YAMP_IS_SPACE_TYPE(chtype)) {
		char* chspace = GetSpaceFromChannelID(where);
		YampPerms perms;
		// ignore the result of the following func, membership is
		// checked prior to this at IsInChannelID
		GetUserPermsInSpace(usr->id, chspace, &perms);
		free(chspace);
		if (!YAMP_HAS_PERM(perms, YAMP_PERM_SEND_MESSAGES)) {
			return YAMP_FORBIDDEN;
		}
	}
	int reply_exists = MessageExists(reply);
	if (!reply_exists && reply) {
        return YAMP_NO_SUCH_REPLY;
	}
	char* reply_author = GetMessageAuthorID(reply);

	YampMessage msg = {0};
	strcpy(msg.channel, where);
	CreateUserObjectFromID(fromWho, &msg.author);
	msg.timestamp = time(NULL);
	msg.type = 0;
	msg.content = strdup(content);
	if (reply) {
		msg.reply = CreateMessageTypeFromID(reply);
	}
	if (attachments && cJSON_IsArray(attachments)) {
		for (int i = 0; i < cJSON_GetArraySize(attachments); i++) {
			YampAttachment* ret =
				ParseAttachmentJSON(cJSON_GetArrayItem(attachments, i));
			if (ret) {
				msg.attachments =
					realloc(msg.attachments,
							(msg.nAttachments + 1) * sizeof(YampAttachment*));
				msg.attachments[msg.nAttachments] = ret;
				msg.nAttachments++;
			}
		}
	}
	GenerateID_Inline(msg.id);
	YampMention** mentions = NULL;
	int nMentions = 0;
	const char* p = msg.content;
	while ((p = strstr(p, "<@")) != NULL) {
		char id[17];
		int used = 0;

		if (sscanf(p, "<@%16[^>]>%n", id, &used) == 1 && used > 0) {
			int dup = 0;
			for (int i = 0; i < nMentions; i++) {
				if (strcmp(mentions[i]->uid, id) == 0) {
					dup = 1;
					break;
				}
			}
			if (!dup) {
				YampMention** tmp =
					realloc(mentions, sizeof *mentions * (nMentions + 1));
				if (!tmp)
					break;
				mentions = tmp;

				YampMention mention = {0};
				snprintf(mention.uid, sizeof mention.uid, "%s", id);
				snprintf(mention.mid, sizeof mention.mid, "%s", msg.id);
				mentions[nMentions++] = DupMentionObject(&mention);
			}
			p += used;
		} else {
			p += 2;
		}
	}
	if (mention_reply && reply && reply_author) {
		int dup = 0;
		for (int i = 0; i < nMentions; i++) {
			if (strcmp(mentions[i]->uid, reply_author) == 0) {
				dup = 1;
				break;
			}
		}
		if (!dup) {
			YampMention** tmp =
				realloc(mentions, sizeof *mentions * (nMentions + 1));
			if (tmp) {
				mentions = tmp;
				YampMention mention = {0};
				snprintf(mention.uid, sizeof mention.uid, "%s", reply_author);
				snprintf(mention.mid, sizeof mention.mid, "%s", msg.id);
				mentions[nMentions++] = DupMentionObject(&mention);
			}
		}
	}
	msg.mentions = mentions;
	msg.nMentions = nMentions;
	InsertMessage(&msg);
	if (YAMP_IS_SPACE_TYPE(chtype)) {
		int outputLen;
		char* space_id = GetSpaceFromChannelID(where);
		cJSON* start = ListSpaceMembersJSONFromID(space_id);
		for (int i = 0; i < cJSON_GetArraySize(start); i++) {
			cJSON* user = cJSON_GetArrayItem(start, i);
			PushRecvIM(cJSON_GetObjectItem(user, "id")->valuestring, where,
					   &msg, nonce);
		}
		free(space_id);
		cJSON_Delete(start);
	} else if (chtype == YAMP_DM) {
		YampChannel* ch = CreateChannelObjectFromID(where);
		PushRecvIM(ch->people[0]->id, where, &msg, nonce);
		PushRecvIM(ch->people[1]->id, where, &msg, nonce);
		FreeChannelObject(ch);
	} else if (chtype == YAMP_GC) {
		int outputLen;
		cJSON* start = ListGCMembersJSONFromID(where);
		for (int i = 0; i < cJSON_GetArraySize(start); i++) {
			cJSON* user = cJSON_GetArrayItem(start, i);
			PushRecvIM(cJSON_GetObjectItem(user, "id")->valuestring, where,
					   &msg, nonce);
		}
		cJSON_Delete(start);
	}
	FreeMessageFields(&msg);
	free(msg.reply); // NULL free is no-op so do not check that
	free(reply_author);
	return YAMP_OK;
}
__attribute__((constructor)) static void RegisterSendMsgEndpoint(void) {
	EndpointHandler h = {
		.endpoint = "SendMessage", .cb = OnSendMessage, .RequiresAuth = 1};
	RegisterEndpoint(&h);
}