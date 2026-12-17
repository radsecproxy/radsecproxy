/* Copyright (c) 2026, Nova Labs */
/* Copyright (c) 2026, CyB0rgg */
/* See LICENSE for licensing information. */

#include "reverse_coa.h"

#include "coa.h"
#include "debug.h"
#include "list.h"
#include "radmsg.h"
#include "udp.h"
#include "util.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

/* rfc 5176 6.3: the same window for duplicate detection and event-timestamp */
#define REVERSE_COA_DEDUP_WINDOW 300
#define MAX_REVERSE_COA_FAILOVER 8

/* the clients registered for one ReverseCoAOperatorRealm value */
struct reverse_coa_realm {
    char *value;
    regex_t regex;
    struct list *routes;
};

struct reverse_coa_route {
    uint32_t refcount;
    pthread_mutex_t refmutex;
    struct client *target;
};

/* where a request went, kept with the duplicate detection slot for retransmissions */
struct reverse_coa_sent {
    struct reverse_coa_route *route;
    uint8_t id;
};

/* the candidates a request could still go to, kept with the request in flight: when the
   one it went to answers that the nas is not there (Error-Cause 403 from a sibling) or
   that it has no route (502 from a proxy of the realm), the next one gets a fresh
   request, rfc 5176 2.3, with the originator's Proxy-State as it came. nothing in the
   texts asks for this; it is this hop's own choice, bounded by the list, and it lives
   and dies with the request. ReverseCoARetryOnNak turns it off */
struct reverse_coa_plan {
    struct radmsg *msg; /* the request as received, before any editing for a hop */
    struct reverse_coa_route *routes[MAX_REVERSE_COA_FAILOVER];
    int n, next;
    uint8_t on_403; /* 403 means not here, try the next: between siblings always, at a hub only with ReverseCoARetryOn403 */
    char why[768];  /* what decided the order, for the log line of the first send (try_send_to_realm_clients()); 192 KB a connection at the 256 in flight, the plan is otherwise a few pointers */
};

static int reverse_coa_retry = 1;
static int reverse_coa_retry_403 = 0; /* a hub walks a realm on 403 too (ReverseCoARetryOn403) */

void reverse_coa_setretry(int on) { reverse_coa_retry = on; }
void reverse_coa_setretry403(int on) { reverse_coa_retry_403 = on; }
static uint32_t *reverse_coa_ttlattr = NULL; /* the TTLAttribute, checked on a request from a server (checkttl()) */
void reverse_coa_setttl(uint32_t *attrtype) { reverse_coa_ttlattr = attrtype; }

/* takes over the references in routes[0..n); NULL when out of memory, the references
   then still belong to the caller */
static struct reverse_coa_plan *reverse_coa_plan_new(struct radmsg *msg, struct reverse_coa_route **routes, int n, uint8_t on_403) {
    struct reverse_coa_plan *plan = malloc(sizeof(*plan));

    if (!plan)
        return NULL;
    plan->msg = radmsg_dup(msg);
    if (!plan->msg) {
        free(plan);
        return NULL;
    }
    memcpy(plan->routes, routes, n * sizeof(*routes));
    plan->n = n;
    plan->next = 0;
    plan->on_403 = on_403;
    plan->why[0] = '\0';
    return plan;
}

void reverse_coa_plan_free(struct reverse_coa_plan *plan) {
    if (!plan)
        return;
    while (plan->next < plan->n)
        reverse_coa_route_deref(plan->routes[plan->next++]);
    radmsg_free(plan->msg);
    free(plan);
}

struct reverse_coa_route *reverse_coa_route_new(struct client *target) {
    struct reverse_coa_route *route = malloc(sizeof(*route));
    if (!route)
        return NULL;
    route->refcount = 1;
    pthread_mutex_init(&route->refmutex, NULL);
    route->target = target;
    return route;
}

static void reverse_coa_route_ref(struct reverse_coa_route *route) {
    if (!route)
        return;
    pthread_mutex_lock(&route->refmutex);
    route->refcount++;
    pthread_mutex_unlock(&route->refmutex);
}

void reverse_coa_route_deref(struct reverse_coa_route *route) {
    uint32_t remaining;

    if (!route)
        return;
    pthread_mutex_lock(&route->refmutex);
    remaining = --route->refcount;
    pthread_mutex_unlock(&route->refmutex);
    if (remaining == 0) {
        pthread_mutex_destroy(&route->refmutex);
        free(route);
    }
}

struct client *_internal_reverse_coa_route_target(struct reverse_coa_route *route) { return route->target; }

static struct list *reverse_coa_realm_list;
static struct list *reverse_coa_sibling_routes; /* clients with ReverseCoASibling, in the order they connected */
static struct list *reverse_coa_nas_routes;
static pthread_mutex_t realm_reverse_coa_lock = PTHREAD_MUTEX_INITIALIZER;

void init_reverse_coa(void) {
    reverse_coa_realm_list = list_create();
    reverse_coa_nas_routes = list_create();
    reverse_coa_sibling_routes = list_create();
    if (!reverse_coa_realm_list || !reverse_coa_nas_routes || !reverse_coa_sibling_routes)
        debugx(1, DBG_ERR, "malloc failed");
}

/* the token naming a client connection in Operator-NAS-Identifier, see addclient() */
int reverse_coa_newtoken(char *token) {
    uint8_t r[REVERSE_COA_TOKEN_LEN / 2];
    int i;

    if (!RAND_bytes(r, sizeof(r)))
        return 0;
    for (i = 0; i < (int)sizeof(r); i++)
        sprintf(token + 2 * i, "%02x", r[i]);
    return 1;
}

/* ReverseCoATokenKey: with it, a client's token is derived from its identity, so it is
   the same after a restart and on every proxy sharing the key (rfc 8559 3.4 obfuscates
   the nas address under a local key the same way) */
static char *reverse_coa_token_key = NULL;

void reverse_coa_settokenkey(const char *key) {
    free(reverse_coa_token_key);
    reverse_coa_token_key = key ? strdup(key) : NULL;
}

/* the first 8 bytes of HMAC-SHA256 over the identity and a qualifier under the key, as
   hex; random when there is no key or no identity */
static int keyedtoken(char *token, const char *identity, const char *qualifier) {
    uint8_t md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    char input[1024];
    int i, n;

    if (!reverse_coa_token_key || !identity || !*identity)
        return reverse_coa_newtoken(token);
    n = snprintf(input, sizeof(input), "%s\n%s", identity, qualifier ? qualifier : "");
    if (n < 0 || n >= (int)sizeof(input))
        return 0;
    if (!HMAC(EVP_sha256(), reverse_coa_token_key, strlen(reverse_coa_token_key), (const uint8_t *)input, n, md, &mdlen) ||
        mdlen < REVERSE_COA_TOKEN_LEN / 2)
        return 0;
    for (i = 0; i < REVERSE_COA_TOKEN_LEN / 2; i++)
        sprintf(token + 2 * i, "%02x", md[i]);
    return 1;
}

/* the token of a connection that has not sent a request yet: its identity (certificate
   subject, psk identity, or the block name) and the address it comes from */
int reverse_coa_peertoken(char *token, const char *identity, const struct sockaddr *addr) {
    char addrbuf[INET6_ADDRSTRLEN];

    return keyedtoken(token, identity, addr ? addr2string((struct sockaddr *)addr, addrbuf, sizeof(addrbuf)) : "");
}

/* the token naming the nas that sent msg: its identity and what it says it is, the
   NAS-Identifier it sends, or its NAS-IP-Address or NAS-IPv6-Address when it sends no
   NAS-Identifier (rfc 2865 4.1 requires one of them), or the address the request came
   from when it sends neither. the same nas gets the same value on every connection,
   from every address and on every proxy with the key, which is what rfc 8559 3.4 asks
   of the value: a token that identifies a nas, obfuscated under a local key. a fleet on
   one certificate gets a token per nas because each nas sends its own NAS-Identifier */
int reverse_coa_nastoken(char *token, const char *identity, struct radmsg *msg, const struct sockaddr *addr) {
    struct tlv *attr = radmsg_gettype(msg, RAD_Attr_NAS_Identifier);
    struct sockaddr_storage nasaddr;
    char qualifier[256];

    if (attr && attr->l) {
        memcpy(qualifier, attr->v, attr->l);
        qualifier[attr->l] = '\0';
    } else if (reverse_coa_nas_addr(msg, &nasaddr))
        addr2string((struct sockaddr *)&nasaddr, qualifier, sizeof(qualifier));
    else
        return reverse_coa_peertoken(token, identity, addr);
    return keyedtoken(token, identity, qualifier);
}

/* every value naming the nas that sent msg, one per name it uses: its NAS-Identifier,
   its NAS-IP-Address or NAS-IPv6-Address, and the address the request came from; empty
   for a name it does not use, and all empty without a key, when the value stays the
   random one the connection got. a nas that sends NAS-Identifier in authentication and
   only its address in accounting is named two ways; a connection keeps every value it
   was named by (learn_nas_identity()) and a request carrying any of them reaches it */
void reverse_coa_nastokens(char tokens[][REVERSE_COA_TOKEN_LEN + 1], const char *identity, struct radmsg *msg, const struct sockaddr *addr) {
    struct tlv *attr = radmsg_gettype(msg, RAD_Attr_NAS_Identifier);
    struct sockaddr_storage nasaddr;
    char qualifier[256];
    int i;

    for (i = 0; i < REVERSE_COA_TOKEN_KINDS; i++)
        tokens[i][0] = '\0';
    if (!reverse_coa_token_key || !identity || !*identity)
        return;
    if (attr && attr->l) {
        memcpy(qualifier, attr->v, attr->l);
        qualifier[attr->l] = '\0';
        if (!keyedtoken(tokens[REVERSE_COA_TOKEN_NASID], identity, qualifier))
            tokens[REVERSE_COA_TOKEN_NASID][0] = '\0';
    }
    if (reverse_coa_nas_addr(msg, &nasaddr) &&
        !keyedtoken(tokens[REVERSE_COA_TOKEN_NASADDR], identity, addr2string((struct sockaddr *)&nasaddr, qualifier, sizeof(qualifier))))
        tokens[REVERSE_COA_TOKEN_NASADDR][0] = '\0';
    if (addr && !reverse_coa_peertoken(tokens[REVERSE_COA_TOKEN_PEER], identity, addr))
        tokens[REVERSE_COA_TOKEN_PEER][0] = '\0';
}

/* the value naming a udp nas: its identity (the block name) and the address it is
   reached at, the NAS-IP-Address or NAS-IPv6-Address it sends, else the address its
   requests come from. a udp nas has no connection to keep values on, so the value has
   to follow from what a request for it carries, and a request for a udp nas carries the
   address it is sent to whatever else it says */
int reverse_coa_udptoken(char *token, const char *identity, struct radmsg *msg, const struct sockaddr *addr) {
    struct sockaddr_storage nasaddr;
    char qualifier[INET6_ADDRSTRLEN];

    if (reverse_coa_nas_addr(msg, &nasaddr))
        return keyedtoken(token, identity, addr2string((struct sockaddr *)&nasaddr, qualifier, sizeof(qualifier)));
    return reverse_coa_peertoken(token, identity, addr);
}

/* a value in slashes is a regexp, anything else is matched literally, as in addrealm() */
static int reverse_coa_realm_regcomp(const char *value, regex_t *re) {
    char *regex, *s;
    int n, rc;

    regex = malloc(2 * strlen(value) + 3);
    if (!regex)
        return 0;
    if (*value == '/') {
        strcpy(regex, value + 1);
        if (*regex && regex[strlen(regex) - 1] == '/')
            regex[strlen(regex) - 1] = '\0';
    } else {
        regex[0] = '^';
        for (n = 1, s = (char *)value; *s; s++) {
            if (*s == '.')
                regex[n++] = '\\';
            regex[n++] = *s;
        }
        regex[n++] = '$';
        regex[n] = '\0';
    }
    rc = regcomp(re, regex, REG_EXTENDED | REG_ICASE | REG_NOSUB);
    free(regex);
    return !rc;
}

static struct reverse_coa_realm *reverse_coa_realm_new(const char *value) {
    struct reverse_coa_realm *r = malloc(sizeof(struct reverse_coa_realm));

    if (!r) {
        debug(DBG_ERR, "reverse_coa_realm_new: malloc failed");
        return NULL;
    }
    r->value = stringcopy(value, 0);
    r->routes = list_create();
    if (r->value && r->routes && reverse_coa_realm_regcomp(value, &r->regex))
        return r;
    debug(DBG_ERR, "reverse_coa_realm_new: failed to add ReverseCoAOperatorRealm %s", value);
    free(r->value);
    list_destroy(r->routes);
    free(r);
    return NULL;
}

/* compiles the block's ReverseCoAOperatorRealm values once, at configuration time */
int reverse_coa_compile_realms(struct clsrvconf *conf) {
    int i, n;

    for (n = 0; conf->reverse_coa_realms && conf->reverse_coa_realms[n]; n++)
        ;
    if (!n)
        return 1;
    conf->reverse_coa_regexes = calloc(n, sizeof(regex_t));
    if (!conf->reverse_coa_regexes)
        return 0;
    for (i = 0; i < n; i++)
        if (!reverse_coa_realm_regcomp(conf->reverse_coa_realms[i], &conf->reverse_coa_regexes[i])) {
            debug(DBG_ERR, "reverse_coa_compile_realms: invalid ReverseCoAOperatorRealm %s", conf->reverse_coa_realms[i]);
            while (i--)
                regfree(&conf->reverse_coa_regexes[i]);
            free(conf->reverse_coa_regexes);
            conf->reverse_coa_regexes = NULL;
            return 0;
        }
    return 1;
}

void reverse_coa_free_realms(struct clsrvconf *conf) {
    int i;

    if (!conf->reverse_coa_regexes)
        return;
    for (i = 0; conf->reverse_coa_realms && conf->reverse_coa_realms[i]; i++)
        regfree(&conf->reverse_coa_regexes[i]);
    free(conf->reverse_coa_regexes);
    conf->reverse_coa_regexes = NULL;
}

/* NASidentifier in slashes is a regexp: the block is a fleet of nases, each connection
   told apart by the NAS-Identifier and address it sends (learn_nas_identity()). a
   literal value names a single nas, as before */
int reverse_coa_compile_nas_identifier(struct clsrvconf *conf) {
    if (!conf->nas_identifier || conf->nas_identifier[0] != '/')
        return 1;
    conf->nas_identifier_regex = malloc(sizeof(regex_t));
    if (!conf->nas_identifier_regex)
        return 0;
    if (reverse_coa_realm_regcomp(conf->nas_identifier, conf->nas_identifier_regex))
        return 1;
    free(conf->nas_identifier_regex);
    conf->nas_identifier_regex = NULL;
    return 0;
}

void reverse_coa_free_nas_identifier(struct clsrvconf *conf) {
    if (!conf->nas_identifier_regex)
        return;
    regfree(conf->nas_identifier_regex);
    free(conf->nas_identifier_regex);
    conf->nas_identifier_regex = NULL;
}

/* returns 1 if one of the block's ReverseCoAOperatorRealm values matches realm */
static int conf_realm_matches(struct clsrvconf *conf, const char *realm) {
    int i;

    for (i = 0; conf->reverse_coa_regexes && conf->reverse_coa_realms[i]; i++)
        if (!regexec(&conf->reverse_coa_regexes[i], realm, 0, NULL, 0))
            return 1;
    return 0;
}

static void reverse_coa_realm_free(struct reverse_coa_realm *r) {
    regfree(&r->regex);
    free(r->value);
    list_destroy(r->routes);
    free(r);
}

/* realm_reverse_coa_lock held */
static struct reverse_coa_realm *reverse_coa_realm_find(const char *value) {
    struct list_node *node;
    struct reverse_coa_realm *r;

    for (node = list_first(reverse_coa_realm_list); node; node = list_next(node)) {
        r = (struct reverse_coa_realm *)node->data;
        if (!strcmp(r->value, value))
            return r;
    }
    return NULL;
}

void register_reverse_coa_client(struct client *client) {
    struct reverse_coa_route *route;
    struct reverse_coa_realm *r;
    int i;

    if (!client || !client->conf || !client->reverse_coa_route)
        return;
    route = client->reverse_coa_route;

    pthread_mutex_lock(&realm_reverse_coa_lock);
    reverse_coa_route_ref(route);
    if (!list_push(reverse_coa_nas_routes, route)) {
        reverse_coa_route_deref(route);
        debug(DBG_ERR, "register_reverse_coa_client: malloc failed");
    }
    if (client->conf->reverse_coa_sibling) {
        reverse_coa_route_ref(route);
        if (!list_push(reverse_coa_sibling_routes, route)) {
            reverse_coa_route_deref(route);
            debug(DBG_ERR, "register_reverse_coa_client: malloc failed");
        } else
            debug(DBG_DBG, "register_reverse_coa_client: client %s registered as a sibling proxy", client->conf->name);
    }
    for (i = 0; client->conf->reverse_coa_realms && client->conf->reverse_coa_realms[i]; i++) {
        r = reverse_coa_realm_find(client->conf->reverse_coa_realms[i]);
        if (!r) {
            r = reverse_coa_realm_new(client->conf->reverse_coa_realms[i]);
            if (!r)
                continue;
            if (!list_push(reverse_coa_realm_list, r)) {
                debug(DBG_ERR, "register_reverse_coa_client: malloc failed");
                reverse_coa_realm_free(r);
                continue;
            }
        }
        reverse_coa_route_ref(route);
        if (!list_push(r->routes, route)) {
            reverse_coa_route_deref(route);
            debug(DBG_ERR, "register_reverse_coa_client: malloc failed");
        } else
            debug(DBG_DBG, "register_reverse_coa_client: client %s registered for realm %s", client->conf->name, r->value);
    }
    pthread_mutex_unlock(&realm_reverse_coa_lock);
}

/* realm_reverse_coa_lock held; returns the number of references dropped */
static int reverse_coa_route_remove(struct list *routes, struct reverse_coa_route *route) {
    int n = 0;

    while (list_count(routes) > 0) {
        uint32_t before = list_count(routes);
        list_removedata(routes, route);
        if (list_count(routes) == before)
            break;
        reverse_coa_route_deref(route);
        n++;
    }
    return n;
}

void unregister_reverse_coa_client(struct client *client) {
    struct reverse_coa_route *route;
    struct reverse_coa_realm *r;
    int i;

    if (!client || !client->conf || !client->reverse_coa_route)
        return;
    route = client->reverse_coa_route;

    pthread_mutex_lock(&realm_reverse_coa_lock);
    reverse_coa_route_remove(reverse_coa_nas_routes, route);
    reverse_coa_route_remove(reverse_coa_sibling_routes, route);
    for (i = 0; client->conf->reverse_coa_realms && client->conf->reverse_coa_realms[i]; i++) {
        r = reverse_coa_realm_find(client->conf->reverse_coa_realms[i]);
        if (!r)
            continue;
        if (reverse_coa_route_remove(r->routes, route))
            debug(DBG_DBG, "unregister_reverse_coa_client: client %s unregistered from realm %s", client->conf->name, r->value);
        if (list_count(r->routes) == 0) {
            list_removedata(reverse_coa_realm_list, r);
            reverse_coa_realm_free(r);
        }
    }
    pthread_mutex_unlock(&realm_reverse_coa_lock);

    /* waits for a send in progress to the client, see send_coa_to_client() */
    pthread_mutex_lock(&route->refmutex);
    route->target = NULL;
    pthread_mutex_unlock(&route->refmutex);
}

static void collect_expired_reverse_coa_rqs(struct client *client, struct list *expired, int all);
static void collect_reverse_coa_resends(struct client *client, struct list *resend);
static void send_reverse_coa_resends(struct list *resend);
static void handle_expired_reverse_coa(struct list *expired);
static int client_carries_token(struct client *client, const char *token);

/* client->reverse_coa_lock held */
static void clear_rqout(struct client *client, struct rqout *rqout) {
    if (rqout->rq) {
        freerq(rqout->rq);
        client->reverse_coa_pending--;
    }
    rqout->rq = NULL;
    rqout->tries = 0;
    memset(&rqout->expiry, 0, sizeof(struct timeval));
}

/* a udp client entry with a reverse coa in flight must outlive the expiry sweep */
int client_has_pending_reverse_coa(struct client *client) {
    int pending;

    if (!client || !client->reverse_coa_rqs)
        return 0;
    pthread_mutex_lock(&client->reverse_coa_lock);
    pending = client->reverse_coa_pending > 0;
    pthread_mutex_unlock(&client->reverse_coa_lock);
    return pending;
}

void free_reverse_coa_rqs(struct client *client) {
    int i;

    if (!client->reverse_coa_rqs)
        return;
    for (i = 0; i < MAX_REQUESTS; i++)
        clear_rqout(client, &client->reverse_coa_rqs[i]);
    free(client->reverse_coa_rqs);
    client->reverse_coa_rqs = NULL;
}

/* server->reverse_coa_lock held */
static void clear_dedup_slot(struct coa_dedup_slot *slot) {
    free(slot->replybuf);
    reverse_coa_route_deref(slot->route);
    memset(slot, 0, sizeof(*slot));
}

static int slot_expired(const struct coa_dedup_slot *slot, time_t now) {
    return now >= slot->received + REVERSE_COA_DEDUP_WINDOW;
}

/* a retransmission of a request still in flight to a udp or dtls client is sent
   again, rfc 5176 2.3; on a tls or tcp connection the transport does that */
static void resend_reverse_coa(struct server *server, struct reverse_coa_route *route, uint8_t id, struct radmsg *msg) {
    struct client *client;
    struct rqout *rqout;
    struct request *rq = NULL;

    pthread_mutex_lock(&route->refmutex);
    client = route->target;
    if (client && (client->conf->type == RAD_UDP || client->conf->type == RAD_DTLS)) {
        pthread_mutex_lock(&client->reverse_coa_lock);
        rqout = client->reverse_coa_rqs ? &client->reverse_coa_rqs[id] : NULL;
        if (rqout && rqout->rq && rqout->rq->rqid == msg->id && !memcmp(rqout->rq->rqauth, msg->auth, 16))
            rq = newrqref(rqout->rq);
        pthread_mutex_unlock(&client->reverse_coa_lock);
        if (rq) {
            debug(DBG_INFO, "resend_reverse_coa: %s (id %d) from server %s sent again to client %s",
                  radmsgtype2string(msg->code), msg->id, server->conf->name, client->conf->name);
            if (sendreply(rq) < 1)
                debug(DBG_ERR, "resend_reverse_coa: sending to client %s failed", client->conf->name);
        }
    }
    pthread_mutex_unlock(&route->refmutex);
}

static int is_coa_duplicate(struct server *server, struct radmsg *msg) {
    struct coa_dedup_slot *slot;
    struct reverse_coa_route *route = NULL;
    time_t now;
    uint8_t *replybuf = NULL;
    uint8_t id = 0;
    int replybuflen = 0;

    pthread_mutex_lock(&server->reverse_coa_lock);
    slot = &server->reverse_coa_seen[msg->id];
    if (!slot->occupied) {
        pthread_mutex_unlock(&server->reverse_coa_lock);
        return 0;
    }
    time(&now);
    if (slot_expired(slot, now)) {
        clear_dedup_slot(slot);
        pthread_mutex_unlock(&server->reverse_coa_lock);
        return 0;
    }
    if (memcmp(slot->auth, msg->auth, 16) != 0) {
        /* new request reusing the id, not a retransmission */
        pthread_mutex_unlock(&server->reverse_coa_lock);
        return 0;
    }
    if (slot->replybuf && slot->replybuflen > 0) {
        replybuf = malloc(slot->replybuflen);
        if (replybuf) {
            memcpy(replybuf, slot->replybuf, slot->replybuflen);
            replybuflen = slot->replybuflen;
        } else
            debug(DBG_ERR, "is_coa_duplicate: malloc failed");
    } else if (slot->route) {
        route = slot->route;
        id = slot->id;
        reverse_coa_route_ref(route);
    }
    pthread_mutex_unlock(&server->reverse_coa_lock);

    if (replybuf) {
        debug(DBG_INFO, "is_coa_duplicate: resending cached response for id %d to server %s",
              msg->id, server->conf->name);
        server->conf->pdef->clientradput(server, replybuf, replybuflen);
        free(replybuf);
    } else if (route) {
        resend_reverse_coa(server, route, id, msg);
        reverse_coa_route_deref(route);
    } else
        debug(DBG_DBG, "is_coa_duplicate: retransmission of id %d from server %s, response pending",
              msg->id, server->conf->name);
    return 1;
}

int _internal_is_coa_duplicate(struct server *server, struct radmsg *msg) { return is_coa_duplicate(server, msg); }

static void expire_coa_dedup_entries(struct server *server) {
    time_t now;
    int i;

    time(&now);
    pthread_mutex_lock(&server->reverse_coa_lock);
    if (now >= server->last_dedup_cleanup + REVERSE_COA_DEDUP_WINDOW) {
        for (i = 0; i < MAX_REQUESTS; i++)
            if (server->reverse_coa_seen[i].occupied && slot_expired(&server->reverse_coa_seen[i], now))
                clear_dedup_slot(&server->reverse_coa_seen[i]);
        server->last_dedup_cleanup = now;
    }
    pthread_mutex_unlock(&server->reverse_coa_lock);
}

static void record_coa_dedup(struct server *server, uint8_t id, uint8_t *auth) {
    struct coa_dedup_slot *slot;

    pthread_mutex_lock(&server->reverse_coa_lock);
    slot = &server->reverse_coa_seen[id];
    clear_dedup_slot(slot);
    memcpy(slot->auth, auth, 16);
    time(&slot->received);
    slot->occupied = 1;
    pthread_mutex_unlock(&server->reverse_coa_lock);
}

void _internal_record_coa_dedup(struct server *server, uint8_t id, uint8_t *auth) { record_coa_dedup(server, id, auth); }

/* takes over the reference held in sent; with replace, a route already in the slot is
   let go, so a retransmission follows the request to the candidate it went to last */
static void record_coa_route_opt(struct server *server, uint8_t id, uint8_t *auth, struct reverse_coa_sent *sent, int replace) {
    struct coa_dedup_slot *slot;
    struct reverse_coa_route *old = NULL;

    pthread_mutex_lock(&server->reverse_coa_lock);
    slot = &server->reverse_coa_seen[id];
    if (slot->occupied && !memcmp(slot->auth, auth, 16) && (!slot->route || replace)) {
        old = slot->route;
        slot->route = sent->route;
        slot->id = sent->id;
        sent->route = NULL;
    }
    pthread_mutex_unlock(&server->reverse_coa_lock);
    reverse_coa_route_deref(old);
    reverse_coa_route_deref(sent->route);
    sent->route = NULL;
}

static void record_coa_route(struct server *server, uint8_t id, uint8_t *auth, struct reverse_coa_sent *sent) {
    record_coa_route_opt(server, id, auth, sent, 0);
}

static void cache_coa_dedup_reply(struct server *server, uint8_t id, uint8_t *auth,
                                  uint8_t *buf, int buflen) {
    struct coa_dedup_slot *slot;

    pthread_mutex_lock(&server->reverse_coa_lock);
    slot = &server->reverse_coa_seen[id];
    if (!slot->occupied || memcmp(slot->auth, auth, 16) != 0 || slot->replybuf) {
        pthread_mutex_unlock(&server->reverse_coa_lock);
        return;
    }
    slot->replybuf = malloc(buflen);
    if (slot->replybuf) {
        memcpy(slot->replybuf, buf, buflen);
        slot->replybuflen = buflen;
    } else
        debug(DBG_ERR, "cache_coa_dedup_reply: malloc failed");
    pthread_mutex_unlock(&server->reverse_coa_lock);
}

void drain_coa_dedup(struct server *server) {
    int i;

    if (!server->reverse_coa_seen)
        return;
    pthread_mutex_lock(&server->reverse_coa_lock);
    for (i = 0; i < MAX_REQUESTS; i++)
        if (server->reverse_coa_seen[i].occupied)
            clear_dedup_slot(&server->reverse_coa_seen[i]);
    pthread_mutex_unlock(&server->reverse_coa_lock);
}

/* another live connection of the block carrying any of the same values from another
   address: two nases on one certificate sending the same NAS-Identifier, or reporting the
   same NAS-IP-Address, which a CoA carrying that value cannot tell apart; the nas the
   request names gets it, else the one that sent a request most recently */
static void warn_token_shared(struct client *from) {
    struct list_node *node;
    struct client *other;
    char a[INET6_ADDRSTRLEN], b[INET6_ADDRSTRLEN];
    char mine[REVERSE_COA_TOKEN_KINDS][REVERSE_COA_TOKEN_LEN + 1];
    int i, shared = 0;

    if (from->conf->type == RAD_UDP || !from->conf->lock)
        return;
    pthread_mutex_lock(&from->reverse_coa_lock);
    memcpy(mine, from->tokens, sizeof(mine));
    pthread_mutex_unlock(&from->reverse_coa_lock);
    pthread_mutex_lock(from->conf->lock);
    for (node = list_first(from->conf->clients); node && !shared; node = list_next(node)) {
        other = (struct client *)node->data;
        if (other == from || !other->addr || !from->addr || addr_equal_ip(other->addr, from->addr))
            continue;
        pthread_mutex_lock(&other->reverse_coa_lock);
        for (i = 0; i < REVERSE_COA_TOKEN_KINDS && !shared; i++)
            shared = mine[i][0] && client_carries_token(other, mine[i]);
        pthread_mutex_unlock(&other->reverse_coa_lock);
        if (shared)
            addr2string(other->addr, b, sizeof(b)); /* other lives while the block's list is held */
    }
    pthread_mutex_unlock(from->conf->lock);
    if (shared)
        debug_limit(DBG_WARN, "learn_nas_identity: client %s: connections from %s and %s report the same NAS, CoA uses the most recent",
                    from->conf->name, addr2string(from->addr, a, sizeof(a)), b);
}

/* notes when the connection last sent a request and the token naming the nas it is,
   see reverse_coa_nastoken(); on a NASidentifier /regexp/ block also what it says it
   is: the NAS-Identifier and the NAS-IP-Address or NAS-IPv6-Address of its own
   requests. a CoA-Request or Disconnect-Request for it carries the same values (rfc
   5176 section 3) */
void learn_nas_identity(struct client *from, struct radmsg *msg) {
    struct tlv *attr;
    struct sockaddr_storage addr;
    char tokens[REVERSE_COA_TOKEN_KINDS][REVERSE_COA_TOKEN_LEN + 1];
    char named[REVERSE_COA_TOKEN_LEN + 1];
    int i, has_addr, changed = 0;

    /* without a key the connection keeps the random value it got, so a request that
       carries it still finds the connection; with one, the nas is named by what it sends */
    memset(tokens, 0, sizeof(tokens));
    named[0] = '\0';
    if (reverse_coa_token_key) {
        reverse_coa_nastokens(tokens, from->identity, msg, from->addr);
        if (!(from->conf->type == RAD_UDP ? reverse_coa_udptoken(named, from->identity, msg, from->addr)
                                          : reverse_coa_nastoken(named, from->identity, msg, from->addr)))
            named[0] = '\0';
    }
    pthread_mutex_lock(&from->reverse_coa_lock);
    time(&from->last_request);
    for (i = 0; i < REVERSE_COA_TOKEN_KINDS; i++)
        if (tokens[i][0])
            memcpy(from->tokens[i], tokens[i], sizeof(from->tokens[i]));
    if (named[0] && strcmp(named, from->token)) {
        memcpy(from->token, named, sizeof(from->token));
        changed = 1;
    }
    pthread_mutex_unlock(&from->reverse_coa_lock);
    if (changed)
        warn_token_shared(from);
    if (!from->conf->nas_identifier_regex)
        return;
    attr = radmsg_gettype(msg, RAD_Attr_NAS_Identifier);
    if (attr && !attr->l)
        attr = NULL;
    has_addr = reverse_coa_nas_addr(msg, &addr);
    if (!attr && !has_addr)
        return;
    pthread_mutex_lock(&from->reverse_coa_lock);
    if (attr) {
        memcpy(from->nas_identifier_seen, attr->v, attr->l);
        from->nas_identifier_seen[attr->l] = '\0';
        from->nas_identifier_seen_len = attr->l;
    }
    if (has_addr) {
        memcpy(&from->nas_addr_seen, &addr, sizeof(addr));
        from->nas_addr_seen_set = 1;
    }
    pthread_mutex_unlock(&from->reverse_coa_lock);
}

/* a fleet block: the nas is the connection whose own NAS-Identifier the request carries
   (and the regexp admits); when either side has no NAS-Identifier, the address it sent.
   returns 1 on a match, 0 when undecided (the caller then tries the connection's own
   address), -1 when the request names another nas */
static int match_learned_nas(struct client *client, struct radmsg *msg) {
    struct tlv *attr = radmsg_gettype(msg, RAD_Attr_NAS_Identifier);
    struct sockaddr_storage addr;
    int result = 0;

    pthread_mutex_lock(&client->reverse_coa_lock);
    if (attr && attr->l && client->nas_identifier_seen_len)
        result = (attr->l == client->nas_identifier_seen_len && !memcmp(attr->v, client->nas_identifier_seen, attr->l) &&
                  !regexec(client->conf->nas_identifier_regex, client->nas_identifier_seen, 0, NULL, 0))
                     ? 1
                     : -1;
    else if (client->nas_addr_seen_set && reverse_coa_nas_addr(msg, &addr))
        result = addr_equal_ip((struct sockaddr *)&client->nas_addr_seen, (struct sockaddr *)&addr) ? 1 : -1;
    pthread_mutex_unlock(&client->reverse_coa_lock);
    return result;
}

/* returns 1 if the request names the client by Operator-NAS-Identifier, NAS-Identifier,
   NAS-IP-Address or NAS-IPv6-Address */
static int match_nas_identifier(struct client *client, struct radmsg *msg) {
    struct tlv *attr;
    const char *id = client->conf->nas_identifier;
    size_t idlen = id ? strlen(id) : 0;
    struct sockaddr_in *sin;
    struct sockaddr_in6 *sin6;
    int learned;

    if (client->conf->nas_identifier_regex) {
        learned = match_learned_nas(client, msg);
        if (learned)
            return learned > 0;
    } else if (id) {
        attr = radmsg_getexttype(msg, RAD_ExtAttr_Operator_NAS_Identifier);
        if (attr && attr->l == idlen + 1 && !memcmp(attr->v + 1, id, idlen))
            return 1;
        attr = radmsg_gettype(msg, RAD_Attr_NAS_Identifier);
        if (attr && attr->l == idlen && !memcmp(attr->v, id, idlen))
            return 1;
    }
    if (!client->addr)
        return 0;
    attr = radmsg_gettype(msg, RAD_Attr_NAS_IP_Address);
    if (attr && attr->l == 4) {
        if (client->addr->sa_family == AF_INET) {
            sin = (struct sockaddr_in *)client->addr;
            if (!memcmp(&sin->sin_addr, attr->v, 4))
                return 1;
        } else if (client->addr->sa_family == AF_INET6) {
            sin6 = (struct sockaddr_in6 *)client->addr;
            if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr) && !memcmp(&sin6->sin6_addr.s6_addr[12], attr->v, 4))
                return 1;
        }
    }
    attr = radmsg_gettype(msg, RAD_Attr_NAS_IPv6_Address);
    if (attr && attr->l == 16 && client->addr->sa_family == AF_INET6) {
        sin6 = (struct sockaddr_in6 *)client->addr;
        if (!memcmp(&sin6->sin6_addr, attr->v, 16))
            return 1;
    }
    return 0;
}

int _internal_match_nas_identifier(struct client *client, struct radmsg *msg) { return match_nas_identifier(client, msg); }

/* the token from Operator-NAS-Identifier, if the attribute has the right shape */
int reverse_coa_token(const struct tlv *attr, char *token) {
    if (!attr || attr->t != RAD_ExtAttr_Operator_NAS_Identifier.t || attr->l != REVERSE_COA_TOKEN_LEN + 1 ||
        attr->v[0] != RAD_ExtAttr_Operator_NAS_Identifier.s)
        return 0;
    memcpy(token, attr->v + 1, REVERSE_COA_TOKEN_LEN);
    token[REVERSE_COA_TOKEN_LEN] = '\0';
    return 1;
}

/* rfc 8559 3.4: access and accounting requests only, once, only with operator-name.
   the value is the connection's token as learn_nas_identity() set it from this request */
int add_operator_nas_identifier(struct client *from, struct radmsg *msg) {
    struct tlv *attr;
    char token[REVERSE_COA_TOKEN_LEN + 1];

    if (!radmsg_gettype(msg, RAD_Attr_Operator_Name) || radmsg_getexttype(msg, RAD_ExtAttr_Operator_NAS_Identifier))
        return 1;
    pthread_mutex_lock(&from->reverse_coa_lock);
    memcpy(token, from->token, sizeof(token));
    pthread_mutex_unlock(&from->reverse_coa_lock);
    attr = makeexttlv(RAD_ExtAttr_Operator_NAS_Identifier, REVERSE_COA_TOKEN_LEN, token);
    if (!attr || !radmsg_add(msg, attr, 0)) {
        freetlv(attr);
        return 0;
    }
    debug(DBG_DBG, "add_operator_nas_identifier: added %s to %s (id %d) from client %s", token,
          radmsgtype2string(msg->code), msg->id, from->conf->name);
    return 1;
}

/* rfc 8559 4.2: removed before the packet reaches the nas */
void strip_operator_attrs(struct radmsg *msg) {
    struct list_node *n, *p = NULL;
    struct tlv *attr;

    n = list_first(msg->attrs);
    while (n) {
        attr = (struct tlv *)n->data;
        if (attr->t == RAD_Attr_Operator_Name ||
            (attr->t == RAD_ExtAttr_Operator_NAS_Identifier.t && attr->l > 0 && attr->v[0] == RAD_ExtAttr_Operator_NAS_Identifier.s)) {
            list_removedata(msg->attrs, attr);
            freetlv(attr);
            n = p ? list_next(p) : list_first(msg->attrs);
        } else {
            p = n;
            n = list_next(n);
        }
    }
}

/* the originator's Proxy-State is for the proxies on the way back and a nas is to
   ignore it (rfc 8559 4.3.2); one that refuses it instead (hostapd's DAS answers
   Error-Cause 401 for attribute 33) gets the request without it. a proxy that leaves
   it out of the request puts it back on the response (rfc 5176 3.1): the plan keeps
   the request as received for that, see answer_pending_request() and
   handle_expired_reverse_coa() */
static void strip_proxy_state(struct radmsg *msg) {
    struct list_node *n, *p = NULL;
    struct tlv *attr;

    n = list_first(msg->attrs);
    while (n) {
        attr = (struct tlv *)n->data;
        if (attr->t == RAD_Attr_Proxy_State) {
            list_removedata(msg->attrs, attr);
            freetlv(attr);
            n = p ? list_next(p) : list_first(msg->attrs);
        } else {
            p = n;
            n = list_next(n);
        }
    }
}

/* a nas on a NASidentifier /regexp/ block is named by what it last sent, the
   NAS-Identifier it uses or the address it reports (learn_nas_identity()); the regexp
   itself names nothing. returns 1 with attr set when something was learned */
static int learned_nas_identification(struct client *to, struct tlv **attr) {
    struct sockaddr_storage addr;
    char id[256];
    uint8_t len;
    int has_addr;

    if (!to->conf->nas_identifier_regex)
        return 0;
    pthread_mutex_lock(&to->reverse_coa_lock);
    len = to->nas_identifier_seen_len;
    if (len)
        memcpy(id, to->nas_identifier_seen, len);
    has_addr = to->nas_addr_seen_set;
    if (has_addr)
        memcpy(&addr, &to->nas_addr_seen, sizeof(addr));
    pthread_mutex_unlock(&to->reverse_coa_lock);
    if (len)
        *attr = maketlv(RAD_Attr_NAS_Identifier, len, id);
    else if (has_addr && addr.ss_family == AF_INET)
        *attr = maketlv(RAD_Attr_NAS_IP_Address, 4, &((struct sockaddr_in *)&addr)->sin_addr);
    else if (has_addr && addr.ss_family == AF_INET6)
        *attr = maketlv(RAD_Attr_NAS_IPv6_Address, 16, &((struct sockaddr_in6 *)&addr)->sin6_addr);
    else
        return 0;
    return 1;
}

/* rfc 8559 4.2: the packet sent to the nas names it, by NASidentifier, by what a
   /regexp/ block learned, or by address */
static int add_nas_identification(struct client *to, struct radmsg *msg) {
    struct tlv *attr = NULL;
    struct sockaddr_in6 *sin6;

    if (radmsg_gettype(msg, RAD_Attr_NAS_Identifier) || radmsg_gettype(msg, RAD_Attr_NAS_IP_Address) ||
        radmsg_gettype(msg, RAD_Attr_NAS_IPv6_Address))
        return 1;
    if (to->conf->nas_identifier && !to->conf->nas_identifier_regex)
        attr = maketlv(RAD_Attr_NAS_Identifier, strlen(to->conf->nas_identifier), to->conf->nas_identifier);
    else if (learned_nas_identification(to, &attr))
        ;
    else if (to->addr && to->addr->sa_family == AF_INET)
        attr = maketlv(RAD_Attr_NAS_IP_Address, 4, &((struct sockaddr_in *)to->addr)->sin_addr);
    else if (to->addr && to->addr->sa_family == AF_INET6) {
        sin6 = (struct sockaddr_in6 *)to->addr;
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr))
            attr = maketlv(RAD_Attr_NAS_IP_Address, 4, &sin6->sin6_addr.s6_addr[12]);
        else
            attr = maketlv(RAD_Attr_NAS_IPv6_Address, 16, &sin6->sin6_addr);
    } else
        return 1;
    if (!attr || !radmsg_add(msg, attr, 0)) {
        freetlv(attr);
        return 0;
    }
    return 1;
}

/* a client with NASidentifier or addOperatorNASIdentifier is the nas, as is any udp
   client; the others are proxies */
static int reverse_coa_conf_is_nas(struct clsrvconf *conf) {
    return conf->type == RAD_UDP || conf->nas_identifier != NULL || conf->add_operator_nas_id;
}

static int reverse_coa_final_hop(struct client *client) {
    return reverse_coa_conf_is_nas(client->conf);
}

/* the peer as address:port; two connections from one host are two connections */
static const char *peer_string(struct client *client, char *buf, size_t size) {
    char a[INET6_ADDRSTRLEN];
    unsigned port = 0;

    if (!client->addr) {
        snprintf(buf, size, "-");
        return buf;
    }
    if (client->addr->sa_family == AF_INET)
        port = ntohs(((struct sockaddr_in *)client->addr)->sin_port);
    else if (client->addr->sa_family == AF_INET6)
        port = ntohs(((struct sockaddr_in6 *)client->addr)->sin6_port);
    snprintf(buf, size, "%s:%u", addr2string(client->addr, a, sizeof(a)), port);
    return buf;
}

/* moves the requests whose answer is overdue out of the client's slots into expired, for
   handle_expired_reverse_coa() once the caller holds no client or route lock: each is
   tried on the next candidate of its plan or answered 502. the slot is freed here, so
   the id is available again at once. the caller holds client->lock */
/* client->reverse_coa_lock held. all: the client is going, every request in flight to
   it is unanswered now */
static void collect_expired_reverse_coa_rqs(struct client *client, struct list *expired, int all) {
    struct timeval now;
    struct rqout *rqout;
    int i;

    if (!client->reverse_coa_rqs)
        return;
    gettimeofday(&now, NULL);
    for (i = 0; i < MAX_REQUESTS; i++) {
        rqout = &client->reverse_coa_rqs[i];
        if (rqout->rq && (all || (rqout->expiry.tv_sec > 0 && now.tv_sec > rqout->expiry.tv_sec))) {
            if (!list_push(expired, rqout->rq)) {
                debug(DBG_ERR, "expire_reverse_coa_rqs: malloc failed");
                return;
            }
            /* sendreply() freed the message once encoded; the nak for the originator
               needs its code and Proxy-State, decoded here while the client is held */
            if (!rqout->rq->msg && rqout->rq->replybuf)
                rqout->rq->msg = buf2radmsg(rqout->rq->replybuf, rqout->rq->replybuflen, client->conf->secret, client->conf->secret_len, NULL);
            if (all)
                debug(DBG_NOTICE, "expire_reverse_coa_rqs: client %s went away with reverse coa request id %d in flight",
                      client->conf->name, i);
            else
                debug(DBG_NOTICE, "expire_reverse_coa_rqs: no answer to reverse coa request id %d from client %s",
                      i, client->conf->name);
            client->reverse_coa_pending--;
            rqout->rq = NULL;
            rqout->tries = 0;
            memset(&rqout->expiry, 0, sizeof(struct timeval));
        }
    }
}

/* client->reverse_coa_lock held. a udp or dtls client gets a request in flight again every
   REQUEST_RETRY_INTERVAL seconds until it answers or the request expires, as a dynamic
   authorization client retransmits (rfc 5176 2.3); a tls or tcp connection delivers once */
static void collect_reverse_coa_resends(struct client *client, struct list *resend) {
    struct timeval now;
    struct rqout *rqout;
    struct request *rq;
    time_t sent;
    int i;

    if (!client->reverse_coa_rqs || (client->conf->type != RAD_UDP && client->conf->type != RAD_DTLS))
        return;
    gettimeofday(&now, NULL);
    for (i = 0; i < MAX_REQUESTS; i++) {
        rqout = &client->reverse_coa_rqs[i];
        if (!rqout->rq || rqout->expiry.tv_sec <= 0 || now.tv_sec > rqout->expiry.tv_sec)
            continue;
        sent = rqout->expiry.tv_sec - client->conf->reverse_coa_timeout;
        if (now.tv_sec < sent + (time_t)rqout->tries * REQUEST_RETRY_INTERVAL)
            continue;
        rq = newrqref(rqout->rq);
        if (!list_push(resend, rq)) {
            debug(DBG_ERR, "collect_reverse_coa_resends: malloc failed");
            freerq(rq);
            return;
        }
        rqout->tries++;
        debug(DBG_INFO, "collect_reverse_coa_resends: reverse coa request id %d to client %s not answered after %ld s, sent again",
              i, client->conf->name, (long)(now.tv_sec - sent));
    }
}

static void send_reverse_coa_resends(struct list *resend) {
    struct request *rq;

    while ((rq = (struct request *)list_shift(resend)))
        if (sendreply(rq) < 1)
            debug(DBG_ERR, "send_reverse_coa_resends: sending to client failed");
}

static int send_reverse_coa_nak(struct server *server, struct radmsg *req, uint32_t error_cause,
                                uint8_t **out_buf, int *out_len) {
    struct radmsg *nak;
    uint8_t nakcode;
    uint8_t *buf = NULL;
    uint8_t ma_zeros[16] = {0};
    int radlen;

    if (out_buf)
        *out_buf = NULL;
    if (out_len)
        *out_len = 0;

    nakcode = coa_nak_code(req->code);
    nak = radmsg_init(nakcode, req->id, req->auth);
    if (!nak) {
        debug(DBG_ERR, "send_reverse_coa_nak: malloc failed");
        return 0;
    }
    if (!radmsg_add(nak, make_error_cause_tlv(error_cause), 0) || radmsg_copy_attrs(nak, req, RAD_Attr_Proxy_State) < 0 ||
        !radmsg_add(nak, maketlv(RAD_Attr_Message_Authenticator, 16, ma_zeros), 0)) {
        debug(DBG_ERR, "send_reverse_coa_nak: malloc failed");
        radmsg_free(nak);
        return 0;
    }
    radlen = radmsg2buf(nak, server->conf->secret, server->conf->secret_len, &buf);
    if (radlen <= 0) {
        debug(DBG_ERR, "send_reverse_coa_nak: radmsg2buf failed");
        radmsg_free(nak);
        return 0;
    }
    debug(DBG_INFO, "send_reverse_coa_nak: sending %s (id %d) with Error-Cause %u to server %s",
          radmsgtype2string(nakcode), nak->id, error_cause, server->conf->name);
    server->conf->pdef->clientradput(server, buf, radlen);
    if (out_buf && out_len) {
        *out_buf = buf;
        *out_len = radlen;
    } else
        free(buf);
    radmsg_free(nak);
    return 1;
}

/* sends a copy of msg to the client with a new id and keeps it for the response.
   from_server or origin says where the response goes; plan, if any, holds the
   candidates left and belongs to the request once it went out. returns 0 when sent,
   else the Error-Cause for the nak. the caller holds the client's route locked, so the
   client cannot go away meanwhile */
static int send_coa_to_client(struct server *from_server, struct request *origin, struct client *to_client,
                              struct radmsg *msg, struct reverse_coa_sent *sent, struct reverse_coa_plan *plan) {
    struct request *rq;
    struct rqout *rqout;
    struct radmsg *copy;
    uint8_t newid;
    int attempts, replybuflen;
    int final_hop = reverse_coa_final_hop(to_client);
    struct clsrvconf *fromconf;
    char peer[INET6_ADDRSTRLEN + 8];

    if (!to_client->reverse_coa_route) {
        debug(DBG_WARN, "send_coa_to_client: client %s not configured for reverse coa", to_client->conf->name);
        return RAD_Err_Request_Not_Routable;
    }
    if (origin && origin->from == to_client) {
        debug(DBG_INFO, "send_coa_to_client: %s (id %d) from client %s would go back to its sender, ignoring",
              radmsgtype2string(msg->code), msg->id, to_client->conf->name);
        return RAD_Err_Request_Not_Routable;
    }

    copy = radmsg_dup(msg);
    if (!copy) {
        debug(DBG_ERR, "send_coa_to_client: malloc failed");
        return RAD_Err_Other_Proxy_Processing_Error;
    }
    /* nobody to answer: a retry for a client that has gone is not sent. tunnel-password
       and the like are obfuscated under the previous hop's secret */
    fromconf = from_server ? from_server->conf : origin && origin->from ? origin->from->conf : NULL;
    if (!fromconf) {
        debug(DBG_INFO, "send_coa_to_client: client that sent %s (id %d) is gone, not sent to client %s",
              radmsgtype2string(msg->code), msg->id, to_client->conf->name);
        radmsg_free(copy);
        return RAD_Err_Request_Not_Routable;
    }
    if (recryptrequestattrs(copy, fromconf, to_client->conf, msg->auth) < 1) {
        debug(DBG_WARN, "send_coa_to_client: reencrypting attributes for client %s failed", to_client->conf->name);
        radmsg_free(copy);
        return RAD_Err_Other_Proxy_Processing_Error;
    }
    if (final_hop) {
        strip_operator_attrs(copy);
        strip_proxy_state(copy);
        if (!add_nas_identification(to_client, copy)) {
            radmsg_free(copy);
            return RAD_Err_Other_Proxy_Processing_Error;
        }
    }
    /* drop the previous hop's message-authenticator before signing, as radsrv() does */
    if (!ensuremsgauthfront(copy)) {
        radmsg_free(copy);
        return RAD_Err_Other_Proxy_Processing_Error;
    }
    rq = newrequest();
    if (!rq) {
        radmsg_free(copy);
        return RAD_Err_Other_Proxy_Processing_Error;
    }

    pthread_mutex_lock(&to_client->reverse_coa_lock);
    if (!to_client->reverse_coa_rqs)
        to_client->reverse_coa_rqs = calloc(MAX_REQUESTS, sizeof(struct rqout));
    if (!to_client->reverse_coa_rqs) {
        pthread_mutex_unlock(&to_client->reverse_coa_lock);
        debug(DBG_ERR, "send_coa_to_client: malloc failed");
        freerq(rq);
        radmsg_free(copy);
        return RAD_Err_Other_Proxy_Processing_Error;
    }
    for (attempts = 0; attempts < MAX_REQUESTS; attempts++) {
        newid = to_client->reverse_coa_nextid++;
        rqout = &to_client->reverse_coa_rqs[newid];
        if (!rqout->rq)
            break;
    }
    if (attempts >= MAX_REQUESTS) {
        pthread_mutex_unlock(&to_client->reverse_coa_lock);
        debug(DBG_WARN, "send_coa_to_client: no free id for client %s", to_client->conf->name);
        freerq(rq);
        radmsg_free(copy);
        return RAD_Err_Other_Proxy_Processing_Error;
    }

    rq->rqid = msg->id;
    memcpy(rq->rqauth, msg->auth, 16);
    rq->to = from_server;
    rq->origin = origin ? newrqref(origin) : NULL;
    rq->from = to_client;
    rq->udpsock = to_client->sock;
    rq->newid = newid;
    /* a udp client gets it on its coa port, not the port it last sent from */
    if (to_client->conf->type == RAD_UDP && to_client->addr) {
        rq->to_override = malloc(sizeof(struct sockaddr_storage));
        if (!rq->to_override) {
            pthread_mutex_unlock(&to_client->reverse_coa_lock);
            debug(DBG_ERR, "send_coa_to_client: malloc failed");
            freerq(rq);
            radmsg_free(copy);
            return RAD_Err_Other_Proxy_Processing_Error;
        }
        memset(rq->to_override, 0, sizeof(struct sockaddr_storage));
        memcpy(rq->to_override, to_client->addr, SOCKADDRP_SIZE(to_client->addr));
        port_set((struct sockaddr *)rq->to_override, (uint16_t)to_client->conf->coaport);
    }
    copy->id = newid;
    memset(copy->auth, 0, 16); /* radmsgsign computes the request authenticator in place */
    rq->msg = copy;
    /* encode under the lock so sentauth is set before rqout->rq is visible */
    replybuflen = radmsg2buf(rq->msg, to_client->conf->secret, to_client->conf->secret_len, &rq->replybuf);
    if (replybuflen <= 0 || !rq->replybuf) {
        pthread_mutex_unlock(&to_client->reverse_coa_lock);
        debug(DBG_ERR, "send_coa_to_client: radmsg2buf failed for client %s", to_client->conf->name);
        freerq(rq);
        return RAD_Err_Other_Proxy_Processing_Error;
    }
    rq->replybuflen = replybuflen;
    rq->plan = plan;
    rqout->rq = rq;
    to_client->reverse_coa_pending++;
    gettimeofday(&rqout->expiry, NULL);
    rqout->expiry.tv_sec += to_client->conf->reverse_coa_timeout;
    rqout->tries = 1;
    memcpy(rqout->sentauth, rq->replybuf + 4, 16);
    pthread_mutex_unlock(&to_client->reverse_coa_lock);

    debug(DBG_INFO, "send_coa_to_client: forwarding %s (id %d -> %d) to client %s (%s)%s%s%s",
          radmsgtype2string(copy->code), msg->id, newid, to_client->conf->name, peer_string(to_client, peer, sizeof(peer)),
          final_hop ? " (NAS)" : "", plan && plan->why[0] ? ": " : "", plan && plan->why[0] ? plan->why : "");
    if (plan)
        plan->why[0] = '\0'; /* said once, not again for the next candidate */
    if (sendreply(newrqref(rq)) < 1) {
        pthread_mutex_lock(&to_client->reverse_coa_lock);
        rq->plan = NULL; /* stays with the caller, which tries the next candidate */
        if (rqout->rq == rq)
            clear_rqout(to_client, rqout);
        pthread_mutex_unlock(&to_client->reverse_coa_lock);
        return RAD_Err_Other_Proxy_Processing_Error;
    }
    if (sent) {
        sent->route = to_client->reverse_coa_route;
        sent->id = newid;
    }
    return 0;
}

/* sends down a route taken from the registry, the caller holds a reference which
   moves to sent when the request went out */
static int send_to_route(struct server *server, struct request *origin, struct reverse_coa_route *route,
                         struct radmsg *msg, struct reverse_coa_sent *sent, struct reverse_coa_plan *plan) {
    int result = RAD_Err_Request_Not_Routable;

    pthread_mutex_lock(&route->refmutex);
    if (route->target)
        result = send_coa_to_client(server, origin, route->target, msg, sent, plan);
    pthread_mutex_unlock(&route->refmutex);
    if (result)
        reverse_coa_route_deref(route);
    return result;
}

/* a single candidate gets a plan as well: the plan carries the request as received,
   which the answer needs for the originator's Proxy-State (rfc 5176 3.1) whichever way
   the request was routed. takes over the caller's reference to route, as send_to_route()
   does; the plan belongs to the request once it went out and is freed here otherwise.
   next is moved past the one route before the send, as the walking loops do, so that
   send_to_route() releases the reference on failure and reverse_coa_plan_free() does not */
static int send_one_route(struct server *server, struct request *origin, struct reverse_coa_route *route,
                          struct radmsg *msg, struct reverse_coa_sent *sent) {
    struct reverse_coa_plan *plan = reverse_coa_plan_new(msg, &route, 1, 0);
    int result;

    if (!plan) {
        reverse_coa_route_deref(route);
        debug(DBG_ERR, "send_one_route: malloc failed");
        return RAD_Err_Other_Proxy_Processing_Error;
    }
    plan->next = 1;
    result = send_to_route(server, origin, route, msg, sent, plan);
    if (result)
        reverse_coa_plan_free(plan);
    return result;
}

/* the nas address named in the request: NAS-IP-Address or NAS-IPv6-Address, port 0 */
int reverse_coa_nas_addr(struct radmsg *msg, struct sockaddr_storage *out) {
    struct tlv *attr;
    struct sockaddr_in *sin;
    struct sockaddr_in6 *sin6;

    memset(out, 0, sizeof(*out));
    attr = radmsg_gettype(msg, RAD_Attr_NAS_IP_Address);
    if (attr && attr->l == 4) {
        sin = (struct sockaddr_in *)out;
        sin->sin_family = AF_INET;
        memcpy(&sin->sin_addr, attr->v, 4);
        return 1;
    }
    attr = radmsg_gettype(msg, RAD_Attr_NAS_IPv6_Address);
    if (attr && attr->l == 16) {
        sin6 = (struct sockaddr_in6 *)out;
        sin6->sin6_family = AF_INET6;
        memcpy(&sin6->sin6_addr, attr->v, 16);
        return 1;
    }
    return 0;
}

/* returns 1 if NAS-Identifier or Operator-NAS-Identifier equals the block's NASidentifier,
   0 if not, -1 if the request carries neither */
static int conf_nas_identifier_match(struct clsrvconf *conf, struct radmsg *msg) {
    struct tlv *attr;
    char id[256];
    size_t len;
    int seen = 0;

    if (!conf->nas_identifier)
        return 0;
    len = strlen(conf->nas_identifier);
    attr = radmsg_gettype(msg, RAD_Attr_NAS_Identifier);
    if (attr) {
        seen = 1;
        if (conf->nas_identifier_regex) {
            memcpy(id, attr->v, attr->l); /* at most 255 octets, the array holds 256 */
            id[attr->l] = '\0';
            if (!regexec(conf->nas_identifier_regex, id, 0, NULL, 0))
                return 1;
        } else if (attr->l == len && !memcmp(attr->v, conf->nas_identifier, len))
            return 1;
    }
    attr = radmsg_getexttype(msg, RAD_ExtAttr_Operator_NAS_Identifier);
    if (attr) {
        seen = 1;
        if (!conf->nas_identifier_regex && attr->l == len + 1 && !memcmp(attr->v + 1, conf->nas_identifier, len))
            return 1;
    }
    return seen ? 0 : -1;
}

/* the single host a client block names, if it names exactly one */
static int conf_host_addr(struct clsrvconf *conf, struct sockaddr_storage *out) {
    struct hostportres *hp;

    if (!conf->hostports || list_count(conf->hostports) != 1)
        return 0;
    hp = (struct hostportres *)list_first(conf->hostports)->data;
    if (!hp || hp->prefixlen != 255 || !hp->addrinfo || !hp->addrinfo->ai_addr)
        return 0;
    memset(out, 0, sizeof(*out));
    memcpy(out, hp->addrinfo->ai_addr, hp->addrinfo->ai_addrlen);
    return 1;
}

#ifdef RADPROT_UDP
/* a udp nas with no client entry right now (idle, or never seen): find or create the
   entry for addr in its client block and send */
static int send_to_udp_block(struct server *server, struct request *origin, struct clsrvconf *conf,
                             struct sockaddr *addr, struct radmsg *msg, struct reverse_coa_sent *sent) {
    struct list_node *node;
    struct client *client = NULL;
    struct reverse_coa_route *route = NULL;
    struct timeval now;
    char tmp[INET6_ADDRSTRLEN];
    int sock;

    sock = udplistenersocket(addr->sa_family);
    if (sock < 0) {
        debug(DBG_WARN, "send_to_udp_block: no udp listener for the address family of %s", addr2string(addr, tmp, sizeof(tmp)));
        return RAD_Err_Request_Not_Routable;
    }
    pthread_mutex_lock(conf->lock);
    for (node = list_first(conf->clients); node; node = list_next(node)) {
        client = (struct client *)node->data;
        if (client->sock == sock && addr_equal_ip(client->addr, addr))
            break;
        client = NULL;
    }
    if (!client) {
        client = addclient(conf, sock, addr, NULL, 0);
        if (client)
            debug(DBG_INFO, "send_to_udp_block: created client %s (%s) for reverse coa", conf->name, addr2string(addr, tmp, sizeof(tmp)));
    }
    if (client) {
        gettimeofday(&now, NULL);
        client->expiry = now.tv_sec + 60;
        route = client->reverse_coa_route;
        reverse_coa_route_ref(route);
    }
    pthread_mutex_unlock(conf->lock);
    if (!client) {
        debug(DBG_ERR, "send_to_udp_block: addclient failed for %s", conf->name);
        return RAD_Err_Other_Proxy_Processing_Error;
    }
    return send_one_route(server, origin, route, msg, sent);
}

/* the client block covering the address in NAS-IP-Address or NAS-IPv6-Address, or the
   block naming a single host whose NASidentifier the request names. with a realm, the
   block must declare it with ReverseCoAOperatorRealm; a block declaring it for another nas
   gives 403 */
static int try_send_to_udp_block(struct server *server, struct request *origin, const char *realm,
                                 struct radmsg *msg, struct reverse_coa_sent *sent) {
    struct sockaddr_storage addr;
    struct clsrvconf *conf = NULL;
    struct list_node *cur = NULL;
    char tmp[INET6_ADDRSTRLEN];
    int result = RAD_Err_Request_Not_Routable;

    if (reverse_coa_nas_addr(msg, &addr)) {
        conf = find_clconf(RAD_UDP, (struct sockaddr *)&addr, NULL, NULL);
        if (conf && realm && !conf_realm_matches(conf, realm))
            conf = NULL;
        if (conf && conf->nas_identifier && conf_nas_identifier_match(conf, msg) == 0) {
            debug(DBG_INFO, "try_send_to_udp_block: client %s matches %s but NASidentifier differs", conf->name, addr2string((struct sockaddr *)&addr, tmp, sizeof(tmp)));
            return RAD_Err_NAS_Identification_Mismatch;
        }
    } else {
        while ((conf = find_clconf_type(RAD_UDP, &cur)))
            if (conf_nas_identifier_match(conf, msg) == 1 && conf_host_addr(conf, &addr) && (!realm || conf_realm_matches(conf, realm)))
                break;
    }
    if (conf) {
        if (conf->nas_identifier || conf->add_operator_nas_id || conf->reverse_coa_realms)
            return send_to_udp_block(server, origin, conf, (struct sockaddr *)&addr, msg, sent);
        debug(DBG_INFO, "try_send_to_udp_block: client %s not configured for reverse coa", conf->name);
        return result;
    }
    /* rfc 8559 3.3: the realm is ours but the nas is not known */
    if (realm)
        for (cur = NULL; (conf = find_clconf_type(RAD_UDP, &cur));)
            if (conf_realm_matches(conf, realm))
                result = RAD_Err_NAS_Identification_Mismatch;
    return result;
}
#endif

/* whether the connection carries the value: the one it adds on the way up, or any it
   has been named by. the caller holds the client's lock */
static int client_carries_token(struct client *client, const char *token) {
    int i;

    if (!strcmp(client->token, token))
        return 1;
    for (i = 0; i < REVERSE_COA_TOKEN_KINDS; i++)
        if (client->tokens[i][0] && !strcmp(client->tokens[i], token))
            return 1;
    return 0;
}

/* what a proxy connection has carried: the Operator-NAS-Identifier of its Access-Request
   and Accounting-Request, and the NAS-Identifier, NAS-IP-Address and NAS-IPv6-Address of
   those, each under the Operator-Name realm of the request. Status-Server packets are
   answered and not used for routing (rfc 5997 1). a CoA-Request or
   Disconnect-Request for the realm goes first to the connection that has carried an
   identifier it carries, see try_send_to_realm_clients(). the octets follow
   the struct in the same allocation, the realm first. guarded by the connection's
   reverse coa lock, freed with the connection */
struct reverse_coa_identifier {
    time_t seen; /* the last request that carried it */
    uint8_t kind;
    uint8_t realmlen;
    uint8_t len;
};

#define IDENTIFIER_REALM(e) ((char *)((e) + 1))
#define IDENTIFIER_VALUE(e) ((uint8_t *)((e) + 1) + (e)->realmlen)

/* operator-nas-identifier before nas-identifier before an address */
static int identifier_class(uint8_t kind) {
    if (kind == REVERSE_COA_ID_ONI)
        return 3;
    if (kind == REVERSE_COA_ID_NASID)
        return 2;
    return 1;
}

static const char *identifier_kind_name(uint8_t kind) {
    switch (kind) {
    case REVERSE_COA_ID_ONI:
        return "Operator-NAS-Identifier";
    case REVERSE_COA_ID_NASID:
        return "NAS-Identifier";
    case REVERSE_COA_ID_NASIP4:
        return "NAS-IP-Address";
    default:
        return "NAS-IPv6-Address";
    }
}

/* a value for a log line: a NAS-Identifier as text with anything unprintable escaped, an
   Operator-NAS-Identifier as its length and first octets in hex, an address as text */
static const char *identifier_text(uint8_t kind, const uint8_t *value, uint8_t len, char *buf, size_t size) {
    size_t n = 0;
    int i;

    if (kind == REVERSE_COA_ID_NASIP4 || kind == REVERSE_COA_ID_NASIP6)
        return inet_ntop(kind == REVERSE_COA_ID_NASIP4 ? AF_INET : AF_INET6, value, buf, size) ? buf : "?";
    if (kind == REVERSE_COA_ID_ONI) {
        n = snprintf(buf, size, "%d octets ", len);
        for (i = 0; i < len && i < 8 && n + 3 < size; i++)
            n += snprintf(buf + n, size - n, "%02x", value[i]);
        if (i < len && n + 3 < size)
            snprintf(buf + n, size - n, "..");
        return buf;
    }
    buf[n++] = '"';
    for (i = 0; i < len && n + 6 < size; i++)
        if (value[i] >= 0x20 && value[i] < 0x7f && value[i] != '"' && value[i] != '\\')
            buf[n++] = value[i];
        else
            n += snprintf(buf + n, size - n, "\\x%02x", value[i]);
    buf[n++] = '"';
    buf[n] = '\0';
    return buf;
}

/* a proxy of a realm remembers what it carries: not a nas, not a sibling, and not a block
   with ReverseCoAIdentifierRouting off */
static int reverse_coa_learns(struct client *client) {
    return client->conf->reverse_coa_realms && !reverse_coa_final_hop(client) && !client->conf->reverse_coa_sibling &&
           client->conf->reverse_coa_identifiers != RSP_REVERSE_COA_IDENTIFIERS_OFF;
}

/* an address that names nothing outside its own host or link, unspecified, loopback,
   link-local or multicast: a thousand nases behind a proxy on their loopback all report
   127.0.0.1 */
static int identifier_addr_routable(uint8_t kind, const uint8_t *a) {
    static const uint8_t zero[16] = {0};

    if (kind == REVERSE_COA_ID_NASIP4)
        return memcmp(a, zero, 4) != 0 && a[0] != 127 && !(a[0] == 169 && a[1] == 254) && a[0] < 224;
    return memcmp(a, zero, 16) != 0 && !(memcmp(a, zero, 15) == 0 && a[15] == 1) && a[0] != 0xff &&
           !(a[0] == 0xfe && (a[1] & 0xc0) == 0x80);
}

/* rfc 8559 3.4: a visited proxy that removes the nas identification puts its realm name
   in NAS-Identifier instead; that value names every nas of the realm and is no key. the
   hub sees the realm name only where Operator-Name carries it (namespace 1), where the
   block names it (a literal ReverseCoAOperatorRealm), or as the Operator-Name value
   without its namespace octet, which is what an operator identified by a registry name
   (namespace 4) puts there */
static int nas_identifier_is_realm_name(struct clsrvconf *conf, const char *realm, const struct tlv *opname, const struct tlv *attr) {
    int i;

    if (attr->l == strlen(realm) && !strncasecmp((char *)attr->v, realm, attr->l))
        return 1;
    if (opname && opname->l > 1 && attr->l == opname->l - 1 && !strncasecmp((char *)attr->v, (char *)opname->v + 1, attr->l))
        return 1;
    for (i = 0; conf->reverse_coa_realms && conf->reverse_coa_realms[i]; i++)
        if (conf->reverse_coa_realms[i][0] != '/' && attr->l == strlen(conf->reverse_coa_realms[i]) &&
            !strncasecmp((char *)attr->v, conf->reverse_coa_realms[i], attr->l))
            return 1;
    return 0;
}

/* the caller holds the connection's reverse coa lock. realms compare without case, as the
   realm regexps do: a literal ReverseCoAOperatorRealm is kept as configured, a request's
   realm as Operator-Name carries it */
static struct reverse_coa_identifier *find_identifier(struct client *client, const char *realm, size_t realmlen, uint8_t kind, const uint8_t *value, uint8_t len) {
    struct reverse_coa_identifier *e;
    int i;

    for (i = 0; i < client->nidentifiers; i++) {
        e = client->identifiers[i];
        if (e->kind == kind && e->len == len && e->realmlen == realmlen && !memcmp(IDENTIFIER_VALUE(e), value, len) &&
            !strncasecmp(IDENTIFIER_REALM(e), realm, realmlen))
            return e;
    }
    return NULL;
}

/* the connection carried value under realm now: a new entry, or the one it has
   refreshed. at ReverseCoAMaxIdentifiers the oldest entry of the lowest precedence present
   goes, so a churning address or nas-identifier never costs the operator-nas-identifier
   of another nas. no i/o under the lock */
static void remember_identifier(struct client *client, const char *realm, uint8_t kind, const uint8_t *value, uint8_t len) {
    struct reverse_coa_identifier *e, *victim = NULL, **grown;
    size_t realmlen = strlen(realm);
    char peer[INET6_ADDRSTRLEN + 8], text[128];
    time_t now;
    long age = 0;
    int i, slot = 0, max, full = 0, limit = client->conf->reverse_coa_max_identifiers ? (int)client->conf->reverse_coa_max_identifiers : REVERSE_COA_IDENTIFIERS;
    uint8_t victimkind = 0;

    if (!len || !realmlen || realmlen > 253)
        return;
    time(&now);
    pthread_mutex_lock(&client->reverse_coa_lock);
    e = find_identifier(client, realm, realmlen, kind, value, len);
    if (e) {
        e->seen = now;
        pthread_mutex_unlock(&client->reverse_coa_lock);
        return;
    }
    e = malloc(sizeof(*e) + realmlen + len);
    if (!e) {
        pthread_mutex_unlock(&client->reverse_coa_lock);
        debug_limit(DBG_ERR, "remember_identifier: malloc failed");
        return;
    }
    e->seen = now;
    e->kind = kind;
    e->realmlen = (uint8_t)realmlen;
    e->len = len;
    memcpy(IDENTIFIER_REALM(e), realm, realmlen);
    memcpy(IDENTIFIER_VALUE(e), value, len);
    if (client->nidentifiers < limit) {
        if (client->nidentifiers == client->maxidentifiers) {
            max = client->maxidentifiers ? 2 * client->maxidentifiers : 8;
            if (max > limit)
                max = limit;
            grown = realloc(client->identifiers, max * sizeof(*grown));
            if (!grown) {
                pthread_mutex_unlock(&client->reverse_coa_lock);
                free(e);
                debug_limit(DBG_ERR, "remember_identifier: malloc failed");
                return;
            }
            client->identifiers = grown;
            client->maxidentifiers = max;
        }
        slot = client->nidentifiers++;
    } else {
        for (i = 0; i < client->nidentifiers; i++)
            if (!victim || identifier_class(client->identifiers[i]->kind) < identifier_class(victim->kind) ||
                (identifier_class(client->identifiers[i]->kind) == identifier_class(victim->kind) && client->identifiers[i]->seen < victim->seen)) {
                victim = client->identifiers[i];
                slot = i;
            }
        victimkind = victim->kind;
        age = (long)(now - victim->seen);
        free(victim);
        full = client->identifiers_full_warned ? 2 : 1;
        client->identifiers_full_warned = 1;
    }
    client->identifiers[slot] = e;
    pthread_mutex_unlock(&client->reverse_coa_lock);
    identifier_text(kind, value, len, text, sizeof(text));
    if (full == 1)
        debug(DBG_WARN, "reverse coa: client %s (%s) has %d identifiers, forgetting the oldest %s entry (%ld s old); check whether the peer sends an identifier per session (newest: %s %s)",
              client->conf->name, peer_string(client, peer, sizeof(peer)), limit, identifier_kind_name(victimkind), age, identifier_kind_name(kind), text);
    else if (full)
        debug_limit(DBG_NOTICE, "reverse coa: client %s (%s) has %d identifiers, forgetting the oldest %s entry (%ld s old); newest: %s %s",
                    client->conf->name, peer_string(client, peer, sizeof(peer)), limit, identifier_kind_name(victimkind), age, identifier_kind_name(kind), text);
    debug(DBG_DBG, "remember_identifier: client %s, realm %s: %s %s", client->conf->name, realm, identifier_kind_name(kind), text);
}

/* the nas identification a request carries, under realm; a v4-mapped NAS-IPv6-Address
   is the v4 address, as match_nas_identifier() takes it for the client's own */
static void learn_nas_identification(struct client *from, const char *realm, struct radmsg *msg) {
    struct tlv *attr;
    struct in6_addr in6;

    attr = radmsg_gettype(msg, RAD_Attr_NAS_Identifier);
    if (attr && attr->l && !nas_identifier_is_realm_name(from->conf, realm, radmsg_gettype(msg, RAD_Attr_Operator_Name), attr))
        remember_identifier(from, realm, REVERSE_COA_ID_NASID, attr->v, attr->l);
    attr = radmsg_gettype(msg, RAD_Attr_NAS_IP_Address);
    if (attr && attr->l == 4 && identifier_addr_routable(REVERSE_COA_ID_NASIP4, attr->v))
        remember_identifier(from, realm, REVERSE_COA_ID_NASIP4, attr->v, 4);
    attr = radmsg_gettype(msg, RAD_Attr_NAS_IPv6_Address);
    if (attr && attr->l == 16) {
        memcpy(&in6, attr->v, 16);
        if (IN6_IS_ADDR_V4MAPPED(&in6)) {
            if (identifier_addr_routable(REVERSE_COA_ID_NASIP4, attr->v + 12))
                remember_identifier(from, realm, REVERSE_COA_ID_NASIP4, attr->v + 12, 4);
        } else if (identifier_addr_routable(REVERSE_COA_ID_NASIP6, attr->v))
            remember_identifier(from, realm, REVERSE_COA_ID_NASIP6, attr->v, 16);
    }
}

/* an Access-Request or Accounting-Request a proxy connection sends: the identifiers it
   carries, under the realm of its Operator-Name, when the block is registered for that
   realm (a connection never holds what it cannot be a route for). the
   operator-nas-identifier only next to operator-name (rfc 8559 3.4), its first instance
   (3.4: any further one is an invalid attribute), at most 64 octets (3.4: none longer is
   created). the values as they are forwarded, after the rewrites */
void learn_reverse_coa_identifiers(struct client *from, struct radmsg *msg) {
    char realmbuf[256], peer[INET6_ADDRSTRLEN + 8];
    char *realm;
    struct tlv *attr;
    int warn = 0;

    if (!reverse_coa_learns(from))
        return;
    realm = extract_operator_realm(msg, realmbuf, sizeof(realmbuf));
    if (!realm || !conf_realm_matches(from->conf, realm))
        return;
    attr = radmsg_getexttype(msg, RAD_ExtAttr_Operator_NAS_Identifier);
    if (attr && attr->l > 1) {
        if (attr->l - 1 <= REVERSE_COA_ONI_MAX)
            remember_identifier(from, realm, REVERSE_COA_ID_ONI, attr->v + 1, attr->l - 1);
        else {
            pthread_mutex_lock(&from->reverse_coa_lock);
            warn = !from->identifier_toolong_warned;
            from->identifier_toolong_warned = 1;
            pthread_mutex_unlock(&from->reverse_coa_lock);
            if (warn)
                debug(DBG_WARN, "reverse coa: client %s (%s) sends an Operator-NAS-Identifier of %d octets, over %d, not learned; routing by NAS-Identifier",
                      from->conf->name, peer_string(from, peer, sizeof(peer)), attr->l - 1, REVERSE_COA_ONI_MAX);
        }
    }
    learn_nas_identification(from, realm, msg);
}

void free_reverse_coa_identifiers(struct client *client) {
    int i;

    if (!client->identifiers)
        return;
    for (i = 0; i < client->nidentifiers; i++)
        free(client->identifiers[i]);
    free(client->identifiers);
    client->identifiers = NULL;
    client->nidentifiers = client->maxidentifiers = 0;
}

/* at teardown: a line for the record, then the entries go with the connection */
void reverse_coa_client_gone(struct client *client) {
    char peer[INET6_ADDRSTRLEN + 8];

    if (client->nidentifiers)
        debug(DBG_INFO, "reverse coa: client %s (%s) gone with %d identifiers", client->conf->name, peer_string(client, peer, sizeof(peer)), client->nidentifiers);
    free_reverse_coa_identifiers(client);
}

/* advice on the configuration, at start and under -p: a route a connection that died
   unnoticed would keep, and a per-connection operator-nas-identifier the originator
   echoes after the connection is gone */
void reverse_coa_check_config(struct list *clconfs, uint8_t level) {
    static int warned_token_key = 0;
    struct list_node *entry;
    struct clsrvconf *conf;

    for (entry = list_first(clconfs); entry; entry = list_next(entry)) {
        conf = (struct clsrvconf *)entry->data;
        if (conf->reverse_coa_realms && !reverse_coa_conf_is_nas(conf) && !conf->reverse_coa_sibling && !conf->keepalive &&
            conf->reverse_coa_identifiers != RSP_REVERSE_COA_IDENTIFIERS_OFF)
            debug(level, "client %s: reverse coa route without tcpKeepalive: a dead connection stays until idleTimeout (default 600 s) and keeps its identifiers, see ReverseCoAIdentifierRouting", conf->name);
        if (conf->add_operator_nas_id && !reverse_coa_token_key && !warned_token_key)
            debug(DBG_WARN, "client %s: addOperatorNASIdentifier without ReverseCoATokenKey: the value identifies the connection, not the NAS, and does not survive a reconnect", conf->name);
    }
    warned_token_key = 1; /* once, however often the configuration is checked */
}

int _internal_reverse_coa_identifier_count(struct client *client) {
    int n;

    pthread_mutex_lock(&client->reverse_coa_lock);
    n = client->nidentifiers;
    pthread_mutex_unlock(&client->reverse_coa_lock);
    return n;
}

time_t _internal_reverse_coa_identifier_seen(struct client *client, const char *realm, uint8_t kind, const void *value, uint8_t len) {
    struct reverse_coa_identifier *e;
    time_t seen = 0;

    pthread_mutex_lock(&client->reverse_coa_lock);
    e = find_identifier(client, realm, strlen(realm), kind, value, len);
    if (e)
        seen = e->seen;
    pthread_mutex_unlock(&client->reverse_coa_lock);
    return seen;
}

int _internal_reverse_coa_identifier_set_seen(struct client *client, const char *realm, uint8_t kind, const void *value, uint8_t len, time_t seen) {
    struct reverse_coa_identifier *e;

    pthread_mutex_lock(&client->reverse_coa_lock);
    e = find_identifier(client, realm, strlen(realm), kind, value, len);
    if (e)
        e->seen = seen;
    pthread_mutex_unlock(&client->reverse_coa_lock);
    return e != NULL;
}

/* the identifiers a request carries, taken once per dispatch: the first
   operator-nas-identifier when a connection could have learned it, the nas-identifier,
   the address (NAS-IP-Address first, a v4-mapped NAS-IPv6-Address as v4). an address
   the learner does not keep is no key either, so an unroutable NAS-IP-Address does not
   hide the NAS-IPv6-Address beside it. the keys are for the entries proxy connections
   learned; a nas block matches as before: a literal NASidentifier block compares both
   addresses with its peer, a fleet block reads them as reverse_coa_nas_addr() does */
struct identifier_keys {
    const uint8_t *oni, *nasid, *addr;
    uint8_t onilen, nasidlen, addrlen, addrkind;
    uint8_t onitoolong; /* the length of an operator-nas-identifier over 64 octets, left out */
    uint8_t addrbuf[16];
    /* the request's address for the log lines, NAS-IP-Address first whatever its value:
       what a nas was matched on, and an address that is no key */
    uint8_t rawlen, rawkind;
    uint8_t rawbuf[16];
};

/* an address attribute as the learner reads it, a v4-mapped NAS-IPv6-Address as v4;
   1 if it is one, routable or not */
static int identifier_addr(struct tlv *attr, int v6, uint8_t *buf, uint8_t *len, uint8_t *kind) {
    struct in6_addr in6;

    if (!attr || attr->l != (v6 ? 16 : 4))
        return 0;
    if (v6) {
        memcpy(&in6, attr->v, 16);
        if (!IN6_IS_ADDR_V4MAPPED(&in6)) {
            memcpy(buf, attr->v, 16);
            *len = 16;
            *kind = REVERSE_COA_ID_NASIP6;
            return 1;
        }
        memcpy(buf, attr->v + 12, 4);
    } else
        memcpy(buf, attr->v, 4);
    *len = 4;
    *kind = REVERSE_COA_ID_NASIP4;
    return 1;
}

static void identifier_keys(struct radmsg *msg, struct identifier_keys *k) {
    struct tlv *attr;

    memset(k, 0, sizeof(*k));
    attr = radmsg_getexttype(msg, RAD_ExtAttr_Operator_NAS_Identifier);
    if (attr && attr->l > 1 && attr->l - 1 <= REVERSE_COA_ONI_MAX) {
        k->oni = attr->v + 1;
        k->onilen = attr->l - 1;
    } else if (attr && attr->l > 1)
        k->onitoolong = attr->l - 1;
    attr = radmsg_gettype(msg, RAD_Attr_NAS_Identifier);
    if (attr && attr->l) {
        k->nasid = attr->v;
        k->nasidlen = attr->l;
    }
    if (!identifier_addr(radmsg_gettype(msg, RAD_Attr_NAS_IP_Address), 0, k->rawbuf, &k->rawlen, &k->rawkind))
        identifier_addr(radmsg_gettype(msg, RAD_Attr_NAS_IPv6_Address), 1, k->rawbuf, &k->rawlen, &k->rawkind);
    if ((identifier_addr(radmsg_gettype(msg, RAD_Attr_NAS_IP_Address), 0, k->addrbuf, &k->addrlen, &k->addrkind) &&
         identifier_addr_routable(k->addrkind, k->addrbuf)) ||
        (identifier_addr(radmsg_gettype(msg, RAD_Attr_NAS_IPv6_Address), 1, k->addrbuf, &k->addrlen, &k->addrkind) &&
         identifier_addr_routable(k->addrkind, k->addrbuf)))
        k->addr = k->addrbuf;
    else
        k->addrlen = k->addrkind = 0;
}

/* the request's identifiers for a log line, in order of precedence */
static const char *identifier_keys_text(const struct identifier_keys *k, char *buf, size_t size) {
    char text[128];
    size_t n = 0;

    buf[0] = '\0';
    if (k->oni)
        n += snprintf(buf + n, size - n, "Operator-NAS-Identifier %s", identifier_text(REVERSE_COA_ID_ONI, k->oni, k->onilen, text, sizeof(text)));
    else if (k->onitoolong)
        n += snprintf(buf + n, size - n, "Operator-NAS-Identifier %d octets, over %d, ignored", k->onitoolong, REVERSE_COA_ONI_MAX);
    if (k->nasid && n < size)
        n += snprintf(buf + n, size - n, "%sNAS-Identifier %s", n ? ", " : "", identifier_text(REVERSE_COA_ID_NASID, k->nasid, k->nasidlen, text, sizeof(text)));
    if (k->rawlen && (!k->addr || k->rawkind != k->addrkind || memcmp(k->rawbuf, k->addr, k->rawlen)) && n < size)
        n += snprintf(buf + n, size - n, "%s%s %s (not a key)", n ? ", " : "", identifier_kind_name(k->rawkind), identifier_text(k->rawkind, k->rawbuf, k->rawlen, text, sizeof(text)));
    if (k->addr && n < size)
        n += snprintf(buf + n, size - n, "%s%s %s", n ? ", " : "", identifier_kind_name(k->addrkind), identifier_text(k->addrkind, k->addr, k->addrlen, text, sizeof(text)));
    if (!n)
        snprintf(buf, size, "nothing");
    return buf;
}

/* the best entry of the connection for the request under realm: its class, 0 for none,
   and when it was seen. the caller holds the connection's reverse coa lock */
static int match_identifiers(struct client *client, const char *realm, size_t realmlen, const struct identifier_keys *k, time_t *seen) {
    struct reverse_coa_identifier *e;
    int i, best = 0, class, hit;

    *seen = 0;
    for (i = 0; i < client->nidentifiers; i++) {
        e = client->identifiers[i];
        class = identifier_class(e->kind);
        if (class < best || (class == best && e->seen <= *seen))
            continue;
        if (e->realmlen != realmlen || strncasecmp(IDENTIFIER_REALM(e), realm, realmlen))
            continue;
        switch (e->kind) {
        case REVERSE_COA_ID_ONI:
            hit = k->oni && e->len == k->onilen && !memcmp(IDENTIFIER_VALUE(e), k->oni, e->len);
            break;
        case REVERSE_COA_ID_NASID:
            hit = k->nasid && e->len == k->nasidlen && !memcmp(IDENTIFIER_VALUE(e), k->nasid, e->len);
            break;
        default:
            hit = k->addr && e->kind == k->addrkind && e->len == k->addrlen && !memcmp(IDENTIFIER_VALUE(e), k->addr, e->len);
            break;
        }
        if (hit) {
            best = class;
            *seen = e->seen;
        }
    }
    return best;
}

/* a nas (final hop) the request names: 3 when its NASidentifier is the request's
   operator-nas-identifier, 2 when named by NAS-Identifier (the block's literal, or what a
   fleet connection sent), 1 when by address, 0 when the request names another nas or
   none */
static int final_hop_class(struct client *client, struct radmsg *msg, const struct identifier_keys *k) {
    const char *id = client->conf->nas_identifier;
    const struct tlv *attr;
    size_t idlen;
    int learned;

    if (id && !client->conf->nas_identifier_regex) {
        idlen = strlen(id);
        /* the raw attribute, as match_nas_identifier() compares it: a literal longer than
           the 64 octets a learned value may have still names this nas */
        attr = radmsg_getexttype(msg, RAD_ExtAttr_Operator_NAS_Identifier);
        if (attr && attr->l == idlen + 1 && !memcmp(attr->v + 1, id, idlen))
            return 3;
        if (k->nasid && k->nasidlen == idlen && !memcmp(k->nasid, id, idlen))
            return 2;
    } else if (client->conf->nas_identifier_regex) {
        learned = match_learned_nas(client, msg);
        if (learned > 0)
            return k->nasid ? 2 : 1;
        if (learned < 0)
            return 0;
    }
    return match_nas_identifier(client, msg) ? 1 : 0;
}

/* the nas named by the token we added on the way out: the connection whose last
   request set that token, see reverse_coa_nastoken(); or a udp block whose name and
   the nas identification in the request give it, the nas address then picks the entry.
   only nases (final hops) are looked at. two connections of one nas (hostapd keeps one
   for authentication and one for accounting) share the token, as do two nases on one
   certificate sending the same NAS-Identifier: the nas the request names (rfc 5176
   section 3) goes first, then the connection that sent a request most recently, which
   is the live one after a reconnection */
static int try_send_to_token_client(struct server *server, struct request *origin, struct radmsg *msg, struct reverse_coa_sent *sent) {
    struct reverse_coa_route *route = NULL, *named = NULL, *candidate;
    struct list_node *node;
    struct sockaddr_storage addr;
    char token[REVERSE_COA_TOKEN_LEN + 1];
    time_t newest = 0, seen;
    int has_addr, matches = 0, same;
#ifdef RADPROT_UDP
    struct clsrvconf *conf;
    struct list_node *cur = NULL;
    char blocktoken[REVERSE_COA_TOKEN_LEN + 1];
#endif

    if (!reverse_coa_token(radmsg_getexttype(msg, RAD_ExtAttr_Operator_NAS_Identifier), token))
        return RAD_Err_Request_Not_Routable;
    has_addr = reverse_coa_nas_addr(msg, &addr);

    pthread_mutex_lock(&realm_reverse_coa_lock);
    for (node = list_first(reverse_coa_nas_routes); node && !named; node = list_next(node)) {
        candidate = (struct reverse_coa_route *)node->data;
        pthread_mutex_lock(&candidate->refmutex);
        if (candidate->target && reverse_coa_final_hop(candidate->target)) {
            pthread_mutex_lock(&candidate->target->reverse_coa_lock);
            same = client_carries_token(candidate->target, token);
            seen = candidate->target->last_request;
            pthread_mutex_unlock(&candidate->target->reverse_coa_lock);
            if (same) {
                matches++;
                if (match_nas_identifier(candidate->target, msg))
                    named = candidate;
                else if (!route || seen > newest) {
                    route = candidate;
                    newest = seen;
                }
            }
        }
        pthread_mutex_unlock(&candidate->refmutex);
    }
    if (named)
        route = named;
    if (route)
        reverse_coa_route_ref(route);
    pthread_mutex_unlock(&realm_reverse_coa_lock);
    if (route) {
        if (matches > 1)
            debug(DBG_DBG, "try_send_to_token_client: Operator-NAS-Identifier matches %d local clients, %s", matches,
                  named ? "using the NAS named in the request" : "using the most recent");
        else
            debug(DBG_DBG, "try_send_to_token_client: Operator-NAS-Identifier matches a local client");
        return send_one_route(server, origin, route, msg, sent);
    }
#ifdef RADPROT_UDP
    /* a udp nas has no connection: its block name and the address the request names it
       by give the value the block added on the way up, see reverse_coa_udptoken() */
    if (has_addr)
        while ((conf = find_clconf_type(RAD_UDP, &cur)))
            if (addressmatches(conf->hostports, (struct sockaddr *)&addr, 0, NULL) &&
                reverse_coa_udptoken(blocktoken, conf->name, msg, NULL) && !strcmp(blocktoken, token))
                return send_to_udp_block(server, origin, conf, (struct sockaddr *)&addr, msg, sent);
#endif
    debug(DBG_DBG, "try_send_to_token_client: Operator-NAS-Identifier not issued by this proxy, routing by realm");
    return RAD_Err_Request_Not_Routable;
}

/* a candidate of the realm: its route, if its realm is a regexp, how it matched the
   request and how recently */
struct realm_candidate {
    struct reverse_coa_route *route;
    int regexp;
    int class;
    time_t seen;
    int order;
};

/* before b in the plan: a literal realm before a regexp, then the better class, then the
   one seen last, then the order they registered */
static int candidate_before(const struct realm_candidate *a, const struct realm_candidate *b) {
    if (a->regexp != b->regexp)
        return !a->regexp;
    return a->class > b->class || (a->class == b->class && (a->seen > b->seen || (a->seen == b->seen && a->order < b->order)));
}

/* keeps the best MAX_REVERSE_COA_FAILOVER in order. returns the route that dropped out,
   for the caller to let go of once it holds no refmutex; entry->route itself when it does
   not make the list */
static struct reverse_coa_route *insert_candidate(struct realm_candidate *c, int *n, const struct realm_candidate *entry) {
    struct reverse_coa_route *out = NULL;
    int i, j;

    for (i = 0; i < *n; i++)
        if (candidate_before(entry, &c[i]))
            break;
    if (i == MAX_REVERSE_COA_FAILOVER)
        return entry->route;
    if (*n == MAX_REVERSE_COA_FAILOVER)
        out = c[*n - 1].route;
    else
        (*n)++;
    for (j = *n - 1; j > i; j--)
        c[j] = c[j - 1];
    c[i] = *entry;
    return out;
}

/* the clients registered for the operator-name realm, rfc 8559 3.3 when only nases are
   registered and none is named. a nas the request names is a candidate, a proxy of the
   realm always is. the clients with a literal realm go first and then the ones with a
   regexp, or a catch-all could get the requests for somebody else's nas. in each group
   the connections that have sent an identifier of the request go first,
   operator-nas-identifier before nas-identifier before an address, the latest one
   first; then the others as they registered. a block with ReverseCoAIdentifierRouting log is scored for the
   log line and placed as if it had carried nothing. the candidates not tried stay with
   the request for a 502 or no answer */
static int try_send_to_realm_clients(struct server *server, struct request *origin, const char *realm,
                                     struct radmsg *msg, struct reverse_coa_sent *sent) {
    struct realm_candidate cand[MAX_REVERSE_COA_FAILOVER], entry;
    struct reverse_coa_route *routes[MAX_REVERSE_COA_FAILOVER], *route, *out, *would = NULL, *seenroutes[64];
    struct reverse_coa_realm *r;
    struct reverse_coa_plan *plan;
    struct list_node *rnode, *node;
    struct identifier_keys keys;
    struct client *target;
    size_t realmlen = strlen(realm);
    time_t seen = 0, wouldseen = 0, now;
    char wouldname[96], chosen[96], text[320], peer[INET6_ADDRSTRLEN + 8], age[32];
    const uint8_t *key = NULL;
    uint8_t keykind = 0, keylen = 0;
    int n = 0, nases = 0, connections = 0, scored = 0, order = 0, nseen = 0, named = 0, pass, i, class = 0, mode, wouldclass = 0, wouldlogged = 0, wouldnas = 0;
    int carried[4] = {0, 0, 0, 0}; /* connections by the class they matched */
    int result = RAD_Err_Request_Not_Routable;

    identifier_keys(msg, &keys);
    wouldname[0] = chosen[0] = '\0';
    pthread_mutex_lock(&realm_reverse_coa_lock);
    for (pass = 0; pass < 2; pass++) {
        if (pass)
            named = n; /* with any of these the regexp ones are only a fallback */
        for (rnode = list_first(reverse_coa_realm_list); rnode; rnode = list_next(rnode)) {
            r = (struct reverse_coa_realm *)rnode->data;
            if ((r->value[0] == '/') != pass || regexec(&r->regex, realm, 0, NULL, 0))
                continue;
            for (node = list_first(r->routes); node; node = list_next(node)) {
                route = (struct reverse_coa_route *)node->data;
                out = NULL;
                pthread_mutex_lock(&route->refmutex);
                target = route->target;
                /* once, whatever the number of realm values the block declares: the routes
                   seen so far, the first 64 of them remembered, the plan after that */
                for (i = 0; target && i < nseen && seenroutes[i] != route; i++)
                    ;
                if (target && i == nseen)
                    for (i = 0; i < n && cand[i].route != route; i++)
                        ;
                else
                    i = -1;
                if (target && i == n) {
                    if (nseen < 64)
                        seenroutes[nseen++] = route;
                    connections++;
                    mode = target->conf->reverse_coa_identifiers;
                    if (mode != RSP_REVERSE_COA_IDENTIFIERS_OFF)
                        scored++;
                    if (reverse_coa_final_hop(target)) {
                        nases++;
                        mode = RSP_REVERSE_COA_IDENTIFIERS_ON;
                        class = final_hop_class(target, msg, &keys);
                        pthread_mutex_lock(&target->reverse_coa_lock);
                        seen = target->last_request;
                        pthread_mutex_unlock(&target->reverse_coa_lock);
                    } else {
                        pthread_mutex_lock(&target->reverse_coa_lock);
                        class = mode == RSP_REVERSE_COA_IDENTIFIERS_OFF ? 0 : match_identifiers(target, realm, realmlen, &keys, &seen);
                        pthread_mutex_unlock(&target->reverse_coa_lock);
                    }
                    if (class && !named) {
                        carried[class]++;
                        if (class > wouldclass || (class == wouldclass && seen > wouldseen)) {
                            would = route;
                            wouldclass = class;
                            wouldseen = seen;
                            wouldlogged = mode == RSP_REVERSE_COA_IDENTIFIERS_LOG;
                            wouldnas = reverse_coa_final_hop(target);
                            snprintf(wouldname, sizeof(wouldname), "%s (%s)", target->conf->name, peer_string(target, peer, sizeof(peer)));
                        }
                    }
                    /* a nas the request does not name answers 403 and is left out */
                    if (class || !reverse_coa_final_hop(target)) {
                        entry.route = route;
                        entry.regexp = pass;
                        entry.class = mode == RSP_REVERSE_COA_IDENTIFIERS_LOG ? 0 : class;
                        entry.seen = mode == RSP_REVERSE_COA_IDENTIFIERS_LOG ? 0 : seen;
                        entry.order = order;
                        route->refcount++; /* refmutex held, so the reference is taken directly */
                        out = insert_candidate(cand, &n, &entry);
                    }
                    order++;
                }
                pthread_mutex_unlock(&route->refmutex);
                if (out)
                    reverse_coa_route_deref(out);
            }
        }
    }
    /* the first of the plan, for the line of the log mode */
    if (n && would && would != cand[0].route) {
        pthread_mutex_lock(&cand[0].route->refmutex);
        if (cand[0].route->target)
            snprintf(chosen, sizeof(chosen), "%s (%s)", cand[0].route->target->conf->name, peer_string(cand[0].route->target, peer, sizeof(peer)));
        pthread_mutex_unlock(&cand[0].route->refmutex);
    }
    pthread_mutex_unlock(&realm_reverse_coa_lock);

    if (!n)
        return nases ? RAD_Err_NAS_Identification_Mismatch : RAD_Err_Request_Not_Routable;
    for (i = 0; i < n; i++)
        routes[i] = cand[i].route;
    plan = reverse_coa_plan_new(msg, routes, n, reverse_coa_retry_403);
    if (!plan) {
        for (i = 0; i < n; i++)
            reverse_coa_route_deref(routes[i]);
        debug(DBG_ERR, "try_send_to_realm_clients: malloc failed");
        return RAD_Err_Other_Proxy_Processing_Error;
    }
    /* what decided it, said once with the first send (send_coa_to_client()) */
    time(&now);
    if (would) {
        if (wouldclass == 3) {
            key = keys.oni;
            keylen = keys.onilen;
            keykind = REVERSE_COA_ID_ONI;
        } else if (wouldclass == 2) {
            key = keys.nasid;
            keylen = keys.nasidlen;
            keykind = REVERSE_COA_ID_NASID;
        } else if (keys.addr && !wouldnas) {
            key = keys.addr;
            keylen = keys.addrlen;
            keykind = keys.addrkind;
        } else {
            /* a nas is matched on the address as it reads it, a key or not */
            key = keys.rawlen ? keys.rawbuf : NULL;
            keylen = keys.rawlen;
            keykind = keys.rawkind;
        }
        /* a nas matched by its configured NASidentifier against a value not kept as a key
           (an operator-nas-identifier over 64 octets) has nothing to print */
        if (key)
            identifier_text(keykind, key, keylen, text, sizeof(text));
        else
            snprintf(text, sizeof(text), "(the client's NASidentifier)");
    }
    /* no age for a nas matched by its configured NASidentifier */
    if (would && wouldseen)
        snprintf(age, sizeof(age), " %ld s ago", (long)(now - wouldseen));
    else
        age[0] = '\0';
    if (would && !wouldlogged)
        snprintf(plan->why, sizeof(plan->why), "realm %.128s: route by %s%s %.200s%.32s, %d of %d connections match, %d candidates",
                 realm, wouldseen ? "" : "configured ", identifier_kind_name(keykind), text, age, carried[wouldclass], connections, n);
    else if (would) {
        snprintf(plan->why, sizeof(plan->why), "realm %.128s: registration order (log mode) selects client %.96s; identifier routing selects client %.96s by %s %.200s%.32s, %d of %d connections match%s",
                 realm, chosen[0] ? chosen : "the same", wouldname, identifier_kind_name(keykind), text, age, carried[wouldclass], connections,
                 chosen[0] ? ", DIFFERS" : "");
        if (chosen[0])
            debug(DBG_NOTICE, "try_send_to_realm_clients: %s (id %d) %s", radmsgtype2string(msg->code), msg->id, plan->why);
    } else if (!scored)
        snprintf(plan->why, sizeof(plan->why), "realm %.128s: identifier routing off, registration order, %d candidates of %d connections", realm, n, connections);
    else
        snprintf(plan->why, sizeof(plan->why), "realm %.128s: no connection matches %.320s, registration order, %d candidates of %d connections",
                 realm, identifier_keys_text(&keys, text, sizeof(text)), n, connections);
    while (result && result != RAD_Err_NAS_Identification_Mismatch && plan->next < plan->n) {
        debug(DBG_DBG, "try_send_to_realm_clients: realm %s, trying candidate %d of %d", realm, plan->next + 1, plan->n);
        result = send_to_route(server, origin, plan->routes[plan->next++], msg, sent, plan);
    }
    if (result)
        reverse_coa_plan_free(plan);
    return result;
}

/* a client the request names by nas identity, for requests without operator-name */
static int try_send_to_nas_client(struct server *server, struct request *origin, struct radmsg *msg, struct reverse_coa_sent *sent) {
    struct reverse_coa_route *route = NULL, *candidate;
    struct list_node *node;

    pthread_mutex_lock(&realm_reverse_coa_lock);
    for (node = list_first(reverse_coa_nas_routes); node && !route; node = list_next(node)) {
        candidate = (struct reverse_coa_route *)node->data;
        pthread_mutex_lock(&candidate->refmutex);
        if (candidate->target && match_nas_identifier(candidate->target, msg))
            route = candidate;
        pthread_mutex_unlock(&candidate->refmutex);
    }
    if (route)
        reverse_coa_route_ref(route);
    pthread_mutex_unlock(&realm_reverse_coa_lock);
    if (!route)
        return RAD_Err_Request_Not_Routable;
    debug(DBG_DBG, "try_send_to_nas_client: the NAS named in the request is a client");
    return send_one_route(server, origin, route, msg, sent);
}

/* the other proxies of this site (ReverseCoASibling), in the order they connected: a
   request for a nas not held here is handed to the first one that takes it, with
   Operator-Name and Operator-NAS-Identifier as they came (the sibling is not the last
   hop). rfc 8559 2.2: how a network gets a CoA from the proxy that received it to the
   one that holds the nas is its own affair. a request that itself came from a sibling
   is never handed on, so the hand-over happens once whatever the number of siblings.
   returns 0 when sent, else the Error-Cause the caller already had */
static int try_send_to_siblings(struct server *server, struct request *origin, struct radmsg *msg, struct reverse_coa_sent *sent, int result) {
    struct reverse_coa_route *siblings[MAX_REVERSE_COA_FAILOVER], *route;
    struct reverse_coa_plan *plan;
    struct list_node *node;
    int n = 0, i, fallback = result;

    if (server && server->conf->reverse_coa_sibling) {
        debug(DBG_DBG, "try_send_to_siblings: %s (id %d) came from sibling %s, not handed on", radmsgtype2string(msg->code), msg->id, server->conf->name);
        return result;
    }
    pthread_mutex_lock(&realm_reverse_coa_lock);
    for (node = list_first(reverse_coa_sibling_routes); node && n < MAX_REVERSE_COA_FAILOVER; node = list_next(node)) {
        route = (struct reverse_coa_route *)node->data;
        pthread_mutex_lock(&route->refmutex);
        if (route->target) {
            siblings[n++] = route;
            route->refcount++;
        }
        pthread_mutex_unlock(&route->refmutex);
    }
    pthread_mutex_unlock(&realm_reverse_coa_lock);
    if (!n)
        return fallback;
    /* the siblings in order; the ones not tried stay with the request for a 403 or 502 */
    plan = reverse_coa_plan_new(msg, siblings, n, 1);
    if (!plan) {
        for (i = 0; i < n; i++)
            reverse_coa_route_deref(siblings[i]);
        debug(DBG_ERR, "try_send_to_siblings: malloc failed");
        return fallback;
    }
    while (result && plan->next < plan->n) {
        debug(DBG_DBG, "try_send_to_siblings: %s (id %d), handing to a sibling proxy", radmsgtype2string(msg->code), msg->id);
        result = send_to_route(server, origin, plan->routes[plan->next++], msg, sent, plan);
    }
    if (result) {
        reverse_coa_plan_free(plan);
        return fallback;
    }
    return 0;
}

/* rfc 5176 section 3: a request names the nas by NAS-Identifier, NAS-IP-Address or
   NAS-IPv6-Address, and across proxies by Operator-NAS-Identifier (rfc 8559 3.4) */
static int names_a_nas(struct radmsg *msg) {
    struct tlv *attr = radmsg_getexttype(msg, RAD_ExtAttr_Operator_NAS_Identifier);
    struct sockaddr_storage addr;

    if (attr && attr->l > 1)
        return 1;
    attr = radmsg_gettype(msg, RAD_Attr_NAS_Identifier);
    return (attr && attr->l) || reverse_coa_nas_addr(msg, &addr);
}

/* by token, then the operator-name realm (rfc 8559 3.2), then the sibling proxies of
   the site; a request without operator-name is routed by nas identity. returns 0 when
   sent, else the Error-Cause for the nak: 502 for a realm not served here (rfc 8559
   3.2), 403 for a nas not found in a realm that is (3.3), 402 when the request names
   no nas at all (rfc 5176 3.5) */
static int dispatch_reverse_coa(struct server *server, struct request *origin, struct radmsg *msg, struct reverse_coa_sent *sent) {
    char realm_buf[256];
    char *realm = extract_operator_realm(msg, realm_buf, sizeof(realm_buf));
    int result;

    sent->route = NULL;
    /* rfc 8559 3.4: operator-nas-identifier only counts next to operator-name */
    if (realm && !try_send_to_token_client(server, origin, msg, sent))
        return 0;
    if (realm) {
        result = try_send_to_realm_clients(server, origin, realm, msg, sent);
#ifdef RADPROT_UDP
        /* a request from a client never creates client entries */
        if (result == RAD_Err_Request_Not_Routable && !origin)
            result = try_send_to_udp_block(server, origin, realm, msg, sent);
#endif
        if (result == RAD_Err_NAS_Identification_Mismatch || result == RAD_Err_Request_Not_Routable)
            result = try_send_to_siblings(server, origin, msg, sent, result);
        if (result == RAD_Err_NAS_Identification_Mismatch && !names_a_nas(msg))
            result = RAD_Err_Missing_Attribute;
        if (result)
            debug_limit(DBG_INFO, "dispatch_reverse_coa: no route for %s (id %d) with Operator-Name realm %s, Error-Cause %d",
                        radmsgtype2string(msg->code), msg->id, realm, result);
        return result;
    }
    result = try_send_to_nas_client(server, origin, msg, sent);
#ifdef RADPROT_UDP
    if (result == RAD_Err_Request_Not_Routable && !origin)
        result = try_send_to_udp_block(server, origin, NULL, msg, sent);
#endif
    if (result)
        debug_limit(DBG_INFO, "dispatch_reverse_coa: no route for %s (id %d) without Operator-Name, Error-Cause %d",
                    radmsgtype2string(msg->code), msg->id, result);
    return result;
}

int _internal_dispatch_reverse_coa(struct server *server, struct request *origin, struct radmsg *msg) { struct reverse_coa_sent sent; int result = dispatch_reverse_coa(server, origin, msg, &sent); reverse_coa_route_deref(sent.route); return result; }

static void route_reverse_coa(struct server *server, struct radmsg *msg) {
    struct reverse_coa_sent sent;
    uint8_t *nakbuf = NULL;
    int naklen = 0, result;

    record_coa_dedup(server, msg->id, msg->auth);
    if (reverse_coa_ttlattr && !checkttl(msg, reverse_coa_ttlattr)) {
        debug_limit(DBG_NOTICE, "route_reverse_coa: ttl exceeded in %s (id %d) from server %s",
                    radmsgtype2string(msg->code), msg->id, server->conf->name);
        result = RAD_Err_Request_Not_Routable;
    } else
        result = dispatch_reverse_coa(server, NULL, msg, &sent);
    if (!result) {
        record_coa_route(server, msg->id, msg->auth, &sent);
        radmsg_free(msg);
        return;
    }
    send_reverse_coa_nak(server, msg, result, &nakbuf, &naklen);
    if (nakbuf) {
        cache_coa_dedup_reply(server, msg->id, msg->auth, nakbuf, naklen);
        free(nakbuf);
    }
    radmsg_free(msg);
}

/* a request from a client with acceptCoA and reverseCoAFallback no coaServer took is
   offered to the reverse coa routes; the response answers rq through
   forward_coa_response(). returns 0 when sent, else the Error-Cause for the nak */
int route_reverse_coa_from_client(struct request *rq) {
    struct reverse_coa_sent sent;
    char realm[256];
    int result;

    /* the realm limits where a client's request can go, so it is required */
    if (!rq || !rq->msg || !rq->from || !extract_operator_realm(rq->msg, realm, sizeof(realm)))
        return RAD_Err_Request_Not_Routable;
    result = dispatch_reverse_coa(NULL, rq, rq->msg, &sent);
    reverse_coa_route_deref(sent.route);
    return result;
}

static void handle_reverse_coa_request(struct server *server, uint8_t *buf, int len) {
    struct radmsg *msg;

    msg = buf2radmsg(buf, len, server->conf->secret, server->conf->secret_len, NULL);
    if (!msg) {
        debug_limit(DBG_INFO, "handle_reverse_coa_request: message decode error (code %d, id %d ?) from server %s",
                    buf[0], buf[1], server->conf->name);
        return;
    }
    if (msg->authstate != RSP_RADMSG_VALID && msg->authstate != RSP_RADMSG_MSGAUTH_VALID) {
        debug_limit(DBG_WARN, "handle_reverse_coa_request: invalid %s in %s (id %d) from server %s, ignoring",
                    msg->authstate == RSP_RADMSG_MSGAUTH_INVALID ? "Message-Authenticator" : "Request Authenticator",
                    radmsgtype2string(msg->code), msg->id, server->conf->name);
        radmsg_free(msg);
        return;
    }
    if (!event_timestamp_fresh(radmsg_gettype(msg, RAD_Attr_Event_Timestamp), REVERSE_COA_DEDUP_WINDOW)) {
        debug_limit(DBG_NOTICE, "handle_reverse_coa_request: stale event-timestamp in %s (id %d) from server %s, ignoring",
                    radmsgtype2string(msg->code), msg->id, server->conf->name);
        radmsg_free(msg);
        return;
    }

    expire_coa_dedup_entries(server);
    if (is_coa_duplicate(server, msg)) {
        radmsg_free(msg);
        return;
    }

    debug(DBG_INFO, "handle_reverse_coa_request: received %s (id %d) from server %s",
          radmsgtype2string(msg->code), msg->id, server->conf->name);
    route_reverse_coa(server, msg);
}

/* answers the request a reverse coa response belongs to: the server it came from,
   or the client whose request was routed down a reverse coa route. returns 1 if
   the response matched a pending request. the caller holds the global lock, under
   which the originating server or client is freed, and deals with expired */
static int answer_pending_request(struct client *from, struct radmsg *msg, struct list *expired) {
    struct rqout *rqout;
    struct request *origin;
    struct server *to_server;
    struct radmsg *reply;
    struct tlv *errorcause;
    struct reverse_coa_plan *plan;
    struct reverse_coa_sent sent = {NULL, 0};
    uint32_t cause = 0;
    uint8_t sentcode, origid;
    uint8_t origauth[16];
    uint8_t *buf = NULL;
    int radlen;

    if (!from->reverse_coa_rqs)
        return 0;

    pthread_mutex_lock(&from->reverse_coa_lock);
    collect_expired_reverse_coa_rqs(from, expired, 0);
    rqout = &from->reverse_coa_rqs[msg->id];
    if (!rqout->rq) {
        pthread_mutex_unlock(&from->reverse_coa_lock);
        debug_limit(DBG_INFO, "forward_coa_response: no pending reverse coa request with id %d from client %s, ignoring %s",
                    msg->id, from->conf->name, radmsgtype2string(msg->code));
        return 0;
    }
    sentcode = rqout->rq->replybuf[0];
    if (msg->code != (sentcode == RAD_CoA_Request ? RAD_CoA_ACK : RAD_Disconnect_ACK) &&
        msg->code != (sentcode == RAD_CoA_Request ? RAD_CoA_NAK : RAD_Disconnect_NAK)) {
        pthread_mutex_unlock(&from->reverse_coa_lock);
        debug(DBG_INFO, "forward_coa_response: %s (id %d) from client %s does not answer the %s sent, ignoring",
              radmsgtype2string(msg->code), msg->id, from->conf->name, radmsgtype2string(sentcode));
        return 0;
    }
    origin = rqout->rq->origin;
    rqout->rq->origin = NULL;
    plan = rqout->rq->plan;
    rqout->rq->plan = NULL;
    to_server = rqout->rq->to;
    origid = rqout->rq->rqid;
    memcpy(origauth, rqout->rq->rqauth, 16);
    clear_rqout(from, rqout);
    pthread_mutex_unlock(&from->reverse_coa_lock);

    errorcause = radmsg_gettype(msg, RAD_Attr_Error_Cause);
    if (errorcause && errorcause->l == 4) {
        cause = tlv2longint(errorcause);
        debug(DBG_INFO, "forward_coa_response: %s (id %d) from client %s with Error-Cause %u",
              radmsgtype2string(msg->code), msg->id, from->conf->name, cause);
    }

    /* a routing nak with candidates left: the next one gets a fresh request and this
       answer is dropped. the global lock is held, as for the first attempt the routes
       were taken at dispatch time, so nothing here enters a client block's lock */
    if (plan && reverse_coa_retry && (msg->code == RAD_CoA_NAK || msg->code == RAD_Disconnect_NAK) &&
        (cause == RAD_Err_Request_Not_Routable || (cause == RAD_Err_NAS_Identification_Mismatch && plan->on_403))) {
        while (plan->next < plan->n) {
            if (send_to_route(to_server, origin, plan->routes[plan->next++], plan->msg, &sent, plan))
                continue;
            debug(DBG_INFO, "forward_coa_response: request id %d tried on the next candidate after Error-Cause %u from client %s",
                  origid, cause, from->conf->name);
            if (to_server)
                record_coa_route_opt(to_server, origid, origauth, &sent, 1);
            else
                reverse_coa_route_deref(sent.route);
            if (origin)
                freerq(origin); /* send_coa_to_client holds its own reference now */
            return 1;
        }
    }
    reply = radmsg_dup(msg);
    /* a nas at the final hop answered a request that went down without the originator's
       Proxy-State (send_coa_to_client); the answer carries the originator's back, rfc
       5176 3.1. every request sent has a plan with the request as received. the test is
       on the answer, not on the hop: a proxy below that left the attribute out gets it
       repaired here too, and a nas that echoed its own keeps it (rfc 8559 4.3.2 wants a
       nas to ignore it; one that returns it did no harm) */
    if (reply && plan && plan->msg && !radmsg_gettype(reply, RAD_Attr_Proxy_State) &&
        radmsg_copy_attrs(reply, plan->msg, RAD_Attr_Proxy_State) < 0) {
        debug(DBG_ERR, "forward_coa_response: unable to copy the Proxy-State attributes back");
        radmsg_free(reply);
        reply = NULL;
    }
    reverse_coa_plan_free(plan);
    if (reply) {
        reply->id = origid;
        memcpy(reply->auth, origauth, 16);
        if (!ensuremsgauthfront(reply)) {
            radmsg_free(reply);
            reply = NULL;
        }
    }
    if (!reply) {
        debug(DBG_ERR, "forward_coa_response: malloc failed");
        if (origin)
            freerq(origin);
    } else if (origin) {
        if (!origin->from) {
            debug(DBG_INFO, "forward_coa_response: client that sent request id %d is gone, dropping %s",
                  origid, radmsgtype2string(msg->code));
            radmsg_free(reply);
            freerq(origin);
        } else {
            debug(DBG_INFO, "forward_coa_response: %s (id %d) from client %s answers request id %d from client %s",
                  radmsgtype2string(msg->code), msg->id, from->conf->name, origid, origin->from->conf->name);
            radmsg_free(origin->msg);
            origin->msg = reply;
            if (sendreply(origin) < 1)
                debug(DBG_ERR, "forward_coa_response: answering request id %d failed", origid);
        }
    } else {
        radlen = radmsg2buf(reply, to_server->conf->secret, to_server->conf->secret_len, &buf);
        radmsg_free(reply);
        if (radlen <= 0)
            debug(DBG_ERR, "forward_coa_response: radmsg2buf failed");
        else {
            debug(DBG_INFO, "forward_coa_response: %s (id %d) from client %s answers request id %d from server %s",
                  radmsgtype2string(msg->code), msg->id, from->conf->name, origid, to_server->conf->name);
            if (!to_server->conf->pdef->clientradput(to_server, buf, radlen))
                debug(DBG_WARN, "forward_coa_response: sending %s (id %d) to server %s failed",
                      radmsgtype2string(msg->code), origid, to_server->conf->name);
            cache_coa_dedup_reply(to_server, origid, origauth, buf, radlen);
            free(buf);
        }
    }
    return 1;
}

int forward_coa_response(struct client *from, struct radmsg *msg) {
    struct list *expired = list_create();
    int result;

    if (!expired) {
        debug(DBG_ERR, "forward_coa_response: malloc failed");
        return 0;
    }
    pthread_mutex_lock(removeclientrqs_sendrq_freeserver_lock());
    result = answer_pending_request(from, msg, expired);
    handle_expired_reverse_coa(expired);
    pthread_mutex_unlock(removeclientrqs_sendrq_freeserver_lock());
    list_free(expired);
    return result;
}

/* the requests collect_expired_reverse_coa_rqs() took out of their slots: one with
   candidates left goes to the next, the others are answered 502 to the server or client
   that sent them, as a request that cannot be forwarded is (draft reverse-coa section
   6.1); the answer is cached for the originator's retransmissions. the caller holds the
   global lock and no client or route lock */
static void handle_expired_reverse_coa(struct list *expired) {
    struct request *rq, *origin;
    struct reverse_coa_plan *plan;
    struct reverse_coa_sent sent;
    struct server *to_server;
    struct radmsg *msg, *orig, *reply;
    uint8_t origid, origauth[16], *buf = NULL;
    int radlen, retried;

    while ((rq = (struct request *)list_shift(expired))) {
        origin = rq->origin;
        rq->origin = NULL;
        plan = rq->plan;
        rq->plan = NULL;
        msg = rq->msg;
        rq->msg = NULL;
        to_server = rq->to;
        origid = rq->rqid;
        memcpy(origauth, rq->rqauth, 16);
        freerq(rq);
        retried = 0;
        if (plan && reverse_coa_retry) {
            sent.route = NULL;
            sent.id = 0;
            while (plan->next < plan->n) {
                if (send_to_route(to_server, origin, plan->routes[plan->next++], plan->msg, &sent, plan))
                    continue;
                debug(DBG_INFO, "handle_expired_reverse_coa: request id %d tried on the next candidate after no answer", origid);
                if (to_server)
                    record_coa_route_opt(to_server, origid, origauth, &sent, 1);
                else
                    reverse_coa_route_deref(sent.route);
                if (origin)
                    freerq(origin); /* send_coa_to_client holds its own reference now */
                retried = 1;
                break;
            }
        }
        if (!retried) {
            /* the nak carries the originator's Proxy-State (rfc 5176 3.1): from the request
               as received, which the plan keeps with the originator's id and authenticator,
               since what went to a nas had it removed. every request sent has a plan; the
               stripped copy is the fallback for one that has not */
            orig = plan && plan->msg ? plan->msg : msg;
            if (orig == msg && msg) {
                msg->id = origid;
                memcpy(msg->auth, origauth, 16);
            }
            if (to_server && orig) {
                debug(DBG_INFO, "handle_expired_reverse_coa: request id %d from server %s not answered, Error-Cause 502", origid, to_server->conf->name);
                if (send_reverse_coa_nak(to_server, orig, RAD_Err_Request_Not_Routable, &buf, &radlen) && buf) {
                    cache_coa_dedup_reply(to_server, origid, origauth, buf, radlen);
                    free(buf);
                    buf = NULL;
                }
            } else if (origin && orig) {
                reply = radmsg_init(coa_nak_code(orig->code), origid, origauth);
                if (reply && (!radmsg_add(reply, make_error_cause_tlv(RAD_Err_Request_Not_Routable), 0) ||
                              radmsg_copy_attrs(reply, orig, RAD_Attr_Proxy_State) < 0 || !ensuremsgauthfront(reply))) {
                    radmsg_free(reply);
                    reply = NULL;
                }
                if (!reply) {
                    debug(DBG_ERR, "handle_expired_reverse_coa: malloc failed");
                    freerq(origin);
                } else if (!origin->from) {
                    debug(DBG_INFO, "handle_expired_reverse_coa: client that sent request id %d is gone", origid);
                    radmsg_free(reply);
                    freerq(origin);
                } else {
                    debug(DBG_INFO, "handle_expired_reverse_coa: request id %d from client %s not answered, Error-Cause 502", origid, origin->from->conf->name);
                    radmsg_free(origin->msg);
                    origin->msg = reply;
                    if (sendreply(origin) < 1)
                        debug(DBG_ERR, "handle_expired_reverse_coa: answering request id %d failed", origid);
                }
            } else if (origin)
                freerq(origin);
            reverse_coa_plan_free(plan);
        }
        radmsg_free(msg);
    }
}

/* once a second from the sweeper thread, and whenever a client answers: the requests
   whose answer is overdue, and the ones a udp or dtls client gets again. the lock order
   is the block's list, the global lock, the client's reverse coa lock, as removeclient()
   and forward_coa_response() have it */
void reverse_coa_expire_clients(struct list *clconfs) {
    struct list_node *confentry, *cliententry;
    struct clsrvconf *conf;
    struct client *client;
    struct list *expired, *resend;

    for (confentry = list_first(clconfs); confentry; confentry = list_next(confentry)) {
        conf = (struct clsrvconf *)confentry->data;
        if (!conf || !conf->clients || !conf->lock)
            continue;
        pthread_mutex_lock(conf->lock);
        for (cliententry = list_first(conf->clients); cliententry; cliententry = list_next(cliententry)) {
            client = (struct client *)cliententry->data;
            if (!client || !client->reverse_coa_rqs || !client->reverse_coa_pending)
                continue;
            expired = list_create();
            resend = list_create();
            if (!expired || !resend) {
                list_free(expired);
                list_free(resend);
                break;
            }
            pthread_mutex_lock(removeclientrqs_sendrq_freeserver_lock());
            pthread_mutex_lock(&client->reverse_coa_lock);
            collect_expired_reverse_coa_rqs(client, expired, 0);
            collect_reverse_coa_resends(client, resend);
            pthread_mutex_unlock(&client->reverse_coa_lock);
            handle_expired_reverse_coa(expired);
            pthread_mutex_unlock(removeclientrqs_sendrq_freeserver_lock());
            send_reverse_coa_resends(resend);
            list_free(expired);
            list_free(resend);
        }
        pthread_mutex_unlock(conf->lock);
    }
}

/* one client, for the tests and for a udp entry about to be removed */
void reverse_coa_expire_client(struct client *client) {
    struct list *expired = list_create();
    struct list *resend = list_create();

    if (!expired || !resend) {
        list_free(expired);
        list_free(resend);
        return;
    }
    pthread_mutex_lock(removeclientrqs_sendrq_freeserver_lock());
    pthread_mutex_lock(&client->reverse_coa_lock);
    collect_expired_reverse_coa_rqs(client, expired, 0);
    collect_reverse_coa_resends(client, resend);
    pthread_mutex_unlock(&client->reverse_coa_lock);
    handle_expired_reverse_coa(expired);
    pthread_mutex_unlock(removeclientrqs_sendrq_freeserver_lock());
    send_reverse_coa_resends(resend);
    list_free(expired);
    list_free(resend);
}

/* the client is torn down: what is in flight to it is unanswered now, not after
   ReverseCoATimeout; the next candidate gets it, or the sender a 502. from
   removelockedclient(), with the block's list held and before the slots are freed */
void reverse_coa_abandon_client(struct client *client) {
    struct list *expired;

    if (!client->reverse_coa_rqs)
        return;
    expired = list_create();
    if (!expired)
        return;
    pthread_mutex_lock(removeclientrqs_sendrq_freeserver_lock());
    pthread_mutex_lock(&client->reverse_coa_lock);
    collect_expired_reverse_coa_rqs(client, expired, 1);
    pthread_mutex_unlock(&client->reverse_coa_lock);
    handle_expired_reverse_coa(expired);
    pthread_mutex_unlock(removeclientrqs_sendrq_freeserver_lock());
    list_free(expired);
}

void invalidate_reverse_coa_rqs_for_server(struct server *server, struct list *clconfs) {
    struct list_node *confentry, *cliententry;
    struct clsrvconf *conf;
    struct client *client;
    struct request *rq;
    struct list *gone = list_create(); /* freed once no lock is held: a plan holds route references */
    int i, cleaned = 0;

    for (confentry = list_first(clconfs); confentry; confentry = list_next(confentry)) {
        conf = (struct clsrvconf *)confentry->data;
        if (!conf || !conf->clients)
            continue;

        pthread_mutex_lock(conf->lock);
        for (cliententry = list_first(conf->clients); cliententry; cliententry = list_next(cliententry)) {
            client = (struct client *)cliententry->data;
            if (!client || !client->reverse_coa_rqs)
                continue;

            pthread_mutex_lock(&client->reverse_coa_lock);
            for (i = 0; i < MAX_REQUESTS; i++) {
                struct rqout *rqout = &client->reverse_coa_rqs[i];
                if (rqout->rq && rqout->rq->to == server) {
                    debug(DBG_DBG, "invalidate_reverse_coa_rqs_for_server: clearing request id %d from client %s (server %s disconnecting)",
                          i, client->conf->name, server->conf->name);
                    if (gone && list_push(gone, rqout->rq)) {
                        client->reverse_coa_pending--;
                        rqout->rq = NULL;
                        memset(&rqout->expiry, 0, sizeof(struct timeval));
                    } else
                        clear_rqout(client, rqout);
                    cleaned++;
                }
            }
            pthread_mutex_unlock(&client->reverse_coa_lock);
        }
        pthread_mutex_unlock(conf->lock);
    }

    if (gone) {
        while ((rq = (struct request *)list_shift(gone)))
            freerq(rq);
        list_free(gone);
    }
    if (cleaned > 0)
        debug(DBG_INFO, "invalidate_reverse_coa_rqs_for_server: cleared %d pending requests for server %s",
              cleaned, server->conf->name);
}

int lookup_reverse_coa_rqauth(struct client *from, uint8_t *buf, int buflen, uint8_t *out_auth) {
    uint8_t resp_id;
    struct rqout *rqout;

    if (buflen < 2 || !from->reverse_coa_rqs)
        return 0;
    if (!IS_COA_RESPONSE(buf[0]))
        return 0;

    resp_id = buf[1];
    pthread_mutex_lock(&from->reverse_coa_lock);
    rqout = &from->reverse_coa_rqs[resp_id];
    if (rqout->rq) {
        memcpy(out_auth, rqout->sentauth, 16);
        pthread_mutex_unlock(&from->reverse_coa_lock);
        return 1;
    }
    pthread_mutex_unlock(&from->reverse_coa_lock);
    return 0;
}

int try_handle_reverse_coa_request(struct server *server, unsigned char *buf, int len) {
    uint8_t code = buf[0];

    if (IS_COA_REQUEST(code)) {
        if (!server->conf->accept_reverse_coa) {
            debug_limit(DBG_INFO, "try_handle_reverse_coa_request: %s from server %s ignored, acceptReverseCoA not enabled",
                        radmsgtype2string(code), server->conf->name);
        } else {
            handle_reverse_coa_request(server, buf, len);
        }
        free(buf);
        return 1;
    }
    return 0;
}

/* Local Variables: */
/* c-file-style: "stroustrup" */
/* End: */
