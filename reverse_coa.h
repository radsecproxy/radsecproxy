/* Copyright (c) 2026, Nova Labs */
/* Copyright (c) 2026, CyB0rgg */
/* See LICENSE for licensing information. */

#ifndef _REVERSE_COA_H
#define _REVERSE_COA_H

#include "radsecproxy.h"

/* the kinds of identifier a proxy connection remembers; the two addresses share the
   lowest precedence, then NAS-Identifier, then Operator-NAS-Identifier */
#define REVERSE_COA_ID_NASIP6 0
#define REVERSE_COA_ID_NASIP4 1
#define REVERSE_COA_ID_NASID 2
#define REVERSE_COA_ID_ONI 3
#define REVERSE_COA_ONI_MAX 64 /* rfc 8559 3.4: none longer is created */

void init_reverse_coa(void);
void register_reverse_coa_client(struct client *client);
void unregister_reverse_coa_client(struct client *client);
int forward_coa_response(struct client *from, struct radmsg *msg);
void invalidate_reverse_coa_rqs_for_server(struct server *server, struct list *clconfs);
void free_reverse_coa_rqs(struct client *client);
int lookup_reverse_coa_rqauth(struct client *from, uint8_t *buf, int buflen, uint8_t *out_auth);
int try_handle_reverse_coa_request(struct server *server, unsigned char *buf, int len);
void drain_coa_dedup(struct server *server);
struct reverse_coa_route *reverse_coa_route_new(struct client *target);
void reverse_coa_route_deref(struct reverse_coa_route *route);
int route_reverse_coa_from_client(struct request *rq);
int add_operator_nas_identifier(struct client *from, struct radmsg *msg);
int reverse_coa_newtoken(char *token);
void reverse_coa_settokenkey(const char *key);
void reverse_coa_setretry(int on);
void reverse_coa_setretry403(int on);
void reverse_coa_setttl(uint32_t *attrtype);
void reverse_coa_expire_clients(struct list *clconfs);
void reverse_coa_expire_client(struct client *client);
void reverse_coa_abandon_client(struct client *client);
void reverse_coa_plan_free(struct reverse_coa_plan *plan);
int reverse_coa_peertoken(char *token, const char *identity, const struct sockaddr *addr);
int reverse_coa_nastoken(char *token, const char *identity, struct radmsg *msg, const struct sockaddr *addr);
void reverse_coa_nastokens(char tokens[][REVERSE_COA_TOKEN_LEN + 1], const char *identity, struct radmsg *msg, const struct sockaddr *addr);
int reverse_coa_udptoken(char *token, const char *identity, struct radmsg *msg, const struct sockaddr *addr);
int reverse_coa_token(const struct tlv *attr, char *token);
void strip_operator_attrs(struct radmsg *msg);
int reverse_coa_nas_addr(struct radmsg *msg, struct sockaddr_storage *out);
int client_has_pending_reverse_coa(struct client *client);
int reverse_coa_compile_realms(struct clsrvconf *conf);
void reverse_coa_free_realms(struct clsrvconf *conf);
int reverse_coa_compile_nas_identifier(struct clsrvconf *conf);
void reverse_coa_free_nas_identifier(struct clsrvconf *conf);
void learn_nas_identity(struct client *from, struct radmsg *msg);
void learn_reverse_coa_identifiers(struct client *from, struct radmsg *msg);
void free_reverse_coa_identifiers(struct client *client);
void reverse_coa_client_gone(struct client *client);
void reverse_coa_check_config(struct list *clconfs, uint8_t level);

/* for the tests */
int _internal_dispatch_reverse_coa(struct server *server, struct request *origin, struct radmsg *msg);
int _internal_is_coa_duplicate(struct server *server, struct radmsg *msg);
void _internal_record_coa_dedup(struct server *server, uint8_t id, uint8_t *auth);
int _internal_match_nas_identifier(struct client *client, struct radmsg *msg);
struct client *_internal_reverse_coa_route_target(struct reverse_coa_route *route);
int _internal_reverse_coa_identifier_count(struct client *client);
time_t _internal_reverse_coa_identifier_seen(struct client *client, const char *realm, uint8_t kind, const void *value, uint8_t len);
int _internal_reverse_coa_identifier_set_seen(struct client *client, const char *realm, uint8_t kind, const void *value, uint8_t len, time_t seen);

#endif /* _REVERSE_COA_H */

/* Local Variables: */
/* c-file-style: "stroustrup" */
/* End: */
