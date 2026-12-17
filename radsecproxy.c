/* Copyright (c) 2007-2009, UNINETT AS
 * Copyright (c) 2010-2013,2015-2016, NORDUnet A/S
 * Copyright (c) 2023, SWITCH
 * Copyright (c) 2026, Nova Labs
 * Copyright (c) 2026, CyB0rgg */
/* See LICENSE for licensing information. */

/* For UDP there is one server instance consisting of udpserverrd and udpserverth
 *              rd is responsible for init and launching wr
 * For TLS there is a server instance that launches tlsserverrd for each TLS peer
 *          each tlsserverrd launches tlsserverwr
 * For each UDP/TLS peer there is clientrd and clientwr, clientwr is responsible
 *          for init and launching rd
 *
 * serverrd will receive a request, processes it and puts it in the requestq of
 *          the appropriate clientwr
 * clientwr monitors its requestq and sends requests
 * clientrd looks for responses, processes them and puts them in the replyq of
 *          the peer the request came from
 * serverwr monitors its reply and sends replies
 *
 * In addition to the main thread, we have:
 * If UDP peers are configured, there will be 2 + 2 * #peers UDP threads
 * If TLS peers are configured, there will initially be 2 * #peers TLS threads
 * For each TLS peer connecting to us there will be 2 more TLS threads
 *       This is only for connected peers
 * Example: With 3 UDP peers and 30 TLS peers, there will be a max of
 *          1 + (2 + 2 * 3) + (2 * 30) + (2 * 30) = 129 threads
 */

/* Bugs:
 * May segfault when dtls connections go down? More testing needed
 * Remove expired stuff from clients request list?
 * Multiple outgoing connections if not enough IDs? (multiple servers per conf?)
 * Useful for TCP accounting? Now we require separate server config for alt port
 */

#define _GNU_SOURCE
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#if defined(HAVE_MALLOPT)
#include <malloc.h>
#endif
#ifdef SYS_SOLARIS
#include <fcntl.h>
#endif
#include "coa.h"
#include "debug.h"
#include "dns.h"
#include "dtls.h"
#include "fticks.h"
#include "fticks_hashmac.h"
#include "hash.h"
#include "hostport.h"
#include "radsecproxy.h"
#include "reverse_coa.h"
#include "tcp.h"
#include "tls.h"
#include "udp.h"
#include "util.h"
#include "radmsgcrypto.h"
#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <libgen.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <pthread.h>
#include <regex.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>

static struct options options;
static struct list *clconfs, *srvconfs;
static struct list *realms;

#ifdef __CYGWIN__
extern int __declspec(dllimport) optind;
extern char __declspec(dllimport) * optarg;
#else
extern int optind;
extern char *optarg;
#endif
static const struct protodefs *protodefs[RAD_PROTOCOUNT];
pthread_attr_t pthread_attr;

/* minimum required declarations to avoid reordering code */
struct realm *adddynamicrealmserver(struct realm *realm, char *id);
void *clientwr(void *arg);
int compileserverconfig(struct clsrvconf *conf, const char *block);
int mergesrvconf(struct clsrvconf *dst, struct clsrvconf *src);
int dynamicconfig(struct server *server);
int confserver_cb(struct gconffile **cf, void *arg, char *block, char *opt, char *val);
void freerealm(struct realm *realm);
void freeclsrvconf(struct clsrvconf *conf);
void freerq(struct request *rq);
void freerqoutdata(struct rqout *rqout);
void rmclientrq(struct request *rq, uint8_t id);

static const struct protodefs *(*protoinits[])(uint8_t) = {udpinit, tlsinit, tcpinit, dtlsinit};

uint8_t protoname2int(const char *name) {
    uint8_t i;

    for (i = 0; i < RAD_PROTOCOUNT; i++)
        if (protodefs[i] && protodefs[i]->name && !strcasecmp(protodefs[i]->name, name))
            return i;
    return 255;
}

/* returns next config with matching address, or NULL */
struct clsrvconf *find_conf(uint8_t type, struct sockaddr *addr, struct list *confs, struct list_node **cur, uint8_t server_p, struct hostportres **hp) {
    struct list_node *entry;
    struct clsrvconf *conf;

    for (entry = (cur && *cur ? (hp && *hp ? *cur : list_next(*cur)) : list_first(confs)); entry; entry = list_next(entry)) {
        conf = (struct clsrvconf *)entry->data;
        if (conf->type == type && addressmatches(conf->hostports, addr, server_p, hp)) {
            if (cur)
                *cur = entry;
            return conf;
        }
    }
    return NULL;
}

struct clsrvconf *find_clconf(uint8_t type, struct sockaddr *addr, struct list_node **cur, struct hostportres **hp) {
    return find_conf(type, addr, clconfs, cur, 0, hp);
}

struct clsrvconf *find_srvconf(uint8_t type, struct sockaddr *addr, struct list_node **cur) {
    return find_conf(type, addr, srvconfs, cur, 1, NULL);
}

struct list *find_all_clconf(uint8_t type, struct sockaddr *addr, struct list_node *cur, struct hostportres **hp) {
    struct list *list = list_create();
    struct clsrvconf *ref = (struct clsrvconf *)cur->data;
    struct clsrvconf *next = ref;
    do {
        if (next->tlsconf == ref->tlsconf && next->pskid && next->pskkeylen)
            if (!list_push(list, next))
                debug(DBG_ERR, "malloc failed");
    } while ((next = find_clconf(type, addr, &cur, hp)) != NULL);
    return list;
}

/* returns next config of given type, or NULL */
struct clsrvconf *find_clconf_type(uint8_t type, struct list_node **cur) {
    struct list_node *entry;
    struct clsrvconf *conf;

    for (entry = (cur && *cur ? list_next(*cur) : list_first(clconfs)); entry; entry = list_next(entry)) {
        conf = (struct clsrvconf *)entry->data;
        if (conf->type == type) {
            if (cur)
                *cur = entry;
            return conf;
        }
    }
    return NULL;
}

struct gqueue *newqueue(void) {
    struct gqueue *q;

    q = malloc(sizeof(struct gqueue));
    if (!q)
        debugx(1, DBG_ERR, "malloc failed");
    q->entries = list_create();
    if (!q->entries)
        debugx(1, DBG_ERR, "malloc failed");
    pthread_mutex_init(&q->mutex, NULL);
    pthread_cond_init(&q->cond, NULL);
    return q;
}

void removequeue(struct gqueue *q) {
    struct list_node *entry;

    if (!q)
        return;
    pthread_mutex_lock(&q->mutex);
    for (entry = list_first(q->entries); entry; entry = list_next(entry))
        freerq((struct request *)entry->data);
    list_free(q->entries);
    pthread_cond_destroy(&q->cond);
    pthread_mutex_unlock(&q->mutex);
    pthread_mutex_destroy(&q->mutex);
    free(q);
}

struct client *addclient(struct clsrvconf *conf, int sock,
                         const struct sockaddr *from, const char *identity, uint8_t lock) {
    struct client *new = NULL;

    if (lock)
        pthread_mutex_lock(conf->lock);
    if (!conf->clients) {
        conf->clients = list_create();
        if (!conf->clients) {
            debug(DBG_ERR, "malloc failed");
            goto out_unlock;
        }
    }

    new = calloc(1, sizeof(struct client));
    if (!new) {
        debug(DBG_ERR, "malloc failed");
        goto out_unlock;
    }

    if (!list_push(conf->clients, new))
        goto out_free_client;

    new->conf = conf;
    new->sock = sock;
    /* the token names the nas once it has sent a request, see learn_nas_identity();
       until then it names the connection */
    new->identity = strdup(identity && *identity ? identity : conf->name);
    if (!new->identity) {
        debug(DBG_ERR, "malloc failed");
        goto out_undo_list;
    }
    if (!reverse_coa_peertoken(new->token, new->identity, from))
        goto out_undo_list;
    memcpy(new->tokens[REVERSE_COA_TOKEN_PEER], new->token, sizeof(new->token));
    /* addr must be set before the client is registered for reverse coa */
    if (from) {
        new->addr = addr_copy((struct sockaddr *)from);
        if (!new->addr) {
            debug(DBG_ERR, "malloc failed for client addr");
            goto out_undo_list;
        }
    }

    if (conf->pdef->addclient)
        conf->pdef->addclient(new);
    else
        new->replyq = newqueue();
    pthread_mutex_init(&new->lock, NULL);
    pthread_mutex_init(&new->reverse_coa_lock, NULL);
    if (conf->reverse_coa_realms || conf->nas_identifier || conf->add_operator_nas_id || conf->reverse_coa_sibling) {
        new->reverse_coa_route = reverse_coa_route_new(new);
        if (!new->reverse_coa_route) {
            debug(DBG_ERR, "malloc failed");
            goto out_undo_client;
        }
        register_reverse_coa_client(new);
    }

    if (lock)
        pthread_mutex_unlock(conf->lock);
    return new;

out_undo_client:
    pthread_mutex_destroy(&new->lock);
    pthread_mutex_destroy(&new->reverse_coa_lock);
    /* udp clients share server_replyq, see addclientudp() */
    if (!conf->pdef->addclient)
        removequeue(new->replyq);
out_undo_list:
    free(new->addr);
    free(new->identity);
    list_removedata(conf->clients, new);
out_free_client:
    free(new);
out_unlock:
    if (lock)
        pthread_mutex_unlock(conf->lock);
    return NULL;
}

pthread_mutex_t *removeclientrqs_sendrq_freeserver_lock(void) {
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    return &lock;
}

/* another holder than the client's table: a reverse coa in flight with it as origin, or
   the reply queue for a moment */
static int rq_referenced(struct request *rq) {
    int held;

    pthread_mutex_lock(&rq->refmutex);
    held = rq->refcount > 1;
    pthread_mutex_unlock(&rq->refmutex);
    return held;
}

/* teardown: the client goes, so a reverse coa in flight that still holds the request
   must not answer it. a dup cache purge leaves the client: a request still held is moved
   to client->reverse_coa_origins, where teardown finds it; purgedupcache() frees it once
   nothing else holds it */
static void removeclientrq_(struct client *client, int i, int teardown) {
    struct request *rq;
    struct rqout *rqout;

    rq = client->rqs[i];
    if (!rq)
        return;

    pthread_mutex_lock(removeclientrqs_sendrq_freeserver_lock());
    if (rq->to) {
        rqout = rq->to->requests + rq->newid;
        pthread_mutex_lock(rqout->lock);
        if (rqout->rq == rq) /* still pointing to our request */
            freerqoutdata(rqout);
        pthread_mutex_unlock(rqout->lock);
    }
    client->rqs[i] = NULL;
    if (teardown)
        rq->from = NULL;
    else if (rq_referenced(rq)) {
        if (!client->reverse_coa_origins)
            client->reverse_coa_origins = list_create();
        if (client->reverse_coa_origins && list_push(client->reverse_coa_origins, rq)) {
            pthread_mutex_unlock(removeclientrqs_sendrq_freeserver_lock());
            return;
        }
        rq->from = NULL; /* no memory to keep it: the late answer is dropped, not the client touched */
    }
    freerq(rq);
    pthread_mutex_unlock(removeclientrqs_sendrq_freeserver_lock());
}

void removeclientrq(struct client *client, int i) {
    removeclientrq_(client, i, 0);
}

void removeclientrqs(struct client *client) {
    struct request *rq;
    int i;

    for (i = 0; i < MAX_REQUESTS; i++)
        removeclientrq_(client, i, 1);
    pthread_mutex_lock(removeclientrqs_sendrq_freeserver_lock());
    if (client->reverse_coa_origins) {
        while ((rq = (struct request *)list_shift(client->reverse_coa_origins))) {
            rq->from = NULL;
            freerq(rq);
        }
        list_free(client->reverse_coa_origins);
        client->reverse_coa_origins = NULL;
    }
    pthread_mutex_unlock(removeclientrqs_sendrq_freeserver_lock());
}

void removelockedclient(struct client *client) {
    struct clsrvconf *conf;

    conf = client->conf;
    if (conf->clients) {
        /* first, so no reverse coa is sent to the client while it is torn down */
        unregister_reverse_coa_client(client);
        removeclientrqs(client);
        removequeue(client->replyq);
        reverse_coa_route_deref(client->reverse_coa_route);
        client->reverse_coa_route = NULL;
        /* what is in flight to it goes to the next candidate or is answered 502 now */
        reverse_coa_abandon_client(client);
        free_reverse_coa_rqs(client);
        reverse_coa_client_gone(client);
        list_removedata(conf->clients, client);
        pthread_mutex_destroy(&client->lock);
        pthread_mutex_destroy(&client->reverse_coa_lock);
        free(client->addr);
        free(client->identity);
        free(client);
    }
}

void removeclient(struct client *client) {
    struct clsrvconf *conf;

    if (!client)
        return;

    conf = client->conf;
    pthread_mutex_lock(conf->lock);
    removelockedclient(client);
    pthread_mutex_unlock(conf->lock);
}

void freeserver(struct server *server, uint8_t destroymutex) {
    struct rqout *rqout, *end;

    if (!server)
        return;

    pthread_mutex_lock(removeclientrqs_sendrq_freeserver_lock());
    if (server->requests) {
        rqout = server->requests;
        for (end = rqout + MAX_REQUESTS; rqout < end; rqout++) {
            freerqoutdata(rqout);
            pthread_mutex_destroy(rqout->lock);
            free(rqout->lock);
        }
        free(server->requests);
    }
    free(server->dynamiclookuparg);
    if (server->ssl) {
        SSL_free(server->ssl);
    }
    if (server->reverse_coa_seen) {
        drain_coa_dedup(server);
        free(server->reverse_coa_seen);
        if (destroymutex)
            pthread_mutex_destroy(&server->reverse_coa_lock);
    }
    if (destroymutex) {
        pthread_mutex_destroy(&server->lock);
        pthread_cond_destroy(&server->newrq_cond);
        pthread_mutex_destroy(&server->newrq_mutex);
    }
    pthread_mutex_unlock(removeclientrqs_sendrq_freeserver_lock());
    free(server);
}

int addserver(struct clsrvconf *conf, const char *dynamiclookuparg) {
    int i;
    pthread_t clientth;

    pthread_mutex_lock(conf->lock);
    if (conf->servers) {
        debug(DBG_ERR, "addserver: currently works with just one server per conf");
        pthread_mutex_unlock(conf->lock);
        return 0;
    }
    conf->servers = malloc(sizeof(struct server));
    if (!conf->servers) {
        debug(DBG_ERR, "malloc failed");
        pthread_mutex_unlock(conf->lock);
        return 0;
    }
    memset(conf->servers, 0, sizeof(struct server));
    conf->servers->conf = conf;

    conf->pdef->setsrcres();

    conf->servers->sock = -1;
    if (conf->pdef->addserverextra)
        conf->pdef->addserverextra(conf);

    conf->servers->requests = calloc(MAX_REQUESTS, sizeof(struct rqout));
    if (!conf->servers->requests) {
        debug(DBG_ERR, "malloc failed");
        goto err_base;
    }
    for (i = 0; i < MAX_REQUESTS; i++) {
        conf->servers->requests[i].lock = malloc(sizeof(pthread_mutex_t));
        if (!conf->servers->requests[i].lock) {
            debug(DBG_ERR, "malloc failed");
            goto err_base;
        }
        if (pthread_mutex_init(conf->servers->requests[i].lock, NULL)) {
            debugerrno(errno, DBG_ERR, "mutex init failed");
            free(conf->servers->requests[i].lock);
            conf->servers->requests[i].lock = NULL;
            goto err_base;
        }
    }
    if (pthread_mutex_init(&conf->servers->lock, NULL)) {
        debugerrno(errno, DBG_ERR, "mutex init failed");
        goto err_base;
    }
    conf->servers->newrq = 0;
    conf->servers->conreset = 0;
    if (pthread_mutex_init(&conf->servers->newrq_mutex, NULL)) {
        debugerrno(errno, DBG_ERR, "mutex init failed");
        goto err_lock;
    }
    if (pthread_cond_init(&conf->servers->newrq_cond, NULL)) {
        debugerrno(errno, DBG_ERR, "mutex init failed");
        goto err_newrq_mutex;
    }

    if (conf->accept_reverse_coa) {
        if (pthread_mutex_init(&conf->servers->reverse_coa_lock, NULL)) {
            debugerrno(errno, DBG_ERR, "mutex init failed");
            goto err_newrq_cond;
        }
        conf->servers->reverse_coa_seen = calloc(MAX_REQUESTS, sizeof(struct coa_dedup_slot));
        if (!conf->servers->reverse_coa_seen) {
            debug(DBG_ERR, "malloc failed");
            goto err_reverse_coa_lock;
        }
    }

    conf->servers->state =
        conf->blockingstartup ? RSP_SERVER_STATE_BLOCKING_STARTUP : RSP_SERVER_STATE_STARTUP;
    if (conf->dynamiclookupcommand)
        conf->servers->dynamiclookuparg = stringcopy(dynamiclookuparg, 0);

    debug(DBG_DBG, "%s: starting new client writer for %s", __func__, conf->name);
    if (pthread_create(&clientth, &pthread_attr, clientwr, (void *)(conf->servers))) {
        debugerrno(errno, DBG_ERR, "addserver: pthread_create failed");
        freeserver(conf->servers, 1);
        conf->servers = NULL;
        pthread_mutex_unlock(conf->lock);
        return 0;
    } else
        pthread_detach(clientth);
    pthread_mutex_unlock(conf->lock);
    return 1;

err_reverse_coa_lock:
    pthread_mutex_destroy(&conf->servers->reverse_coa_lock);
err_newrq_cond:
    pthread_cond_destroy(&conf->servers->newrq_cond);
err_newrq_mutex:
    pthread_mutex_destroy(&conf->servers->newrq_mutex);
err_lock:
    pthread_mutex_destroy(&conf->servers->lock);
err_base:
    freeserver(conf->servers, 0);
    conf->servers = NULL;
    pthread_mutex_unlock(conf->lock);
    return 0;
}

struct request *newrqref(struct request *rq) {
    if (rq) {
        pthread_mutex_lock(&rq->refmutex);
        rq->refcount++;
        pthread_mutex_unlock(&rq->refmutex);
    }
    return rq;
}

void freerq(struct request *rq) {
    if (!rq)
        return;
    pthread_mutex_lock(&rq->refmutex);
    debug(DBG_DBG, "freerq: called with refcount %d", rq->refcount);
    if (--rq->refcount) {
        pthread_mutex_unlock(&rq->refmutex);
        return;
    }
    pthread_mutex_unlock(&rq->refmutex);
    if (rq->origusername)
        free(rq->origusername);
    if (rq->buf) {
        memset(rq->buf, 0, rq->buflen);
        free(rq->buf);
    }
    if (rq->replybuf && rq->replybuflen > 0) {
        memset(rq->replybuf, 0, rq->replybuflen);
        free(rq->replybuf);
    }
    if (rq->msg)
        radmsg_free(rq->msg);
    if (rq->plan)
        reverse_coa_plan_free(rq->plan);
    if (rq->to_override)
        free(rq->to_override);
    if (rq->origin)
        freerq(rq->origin);
    pthread_mutex_destroy(&rq->refmutex);
    free(rq);
}

void freerqoutdata(struct rqout *rqout) {
    if (!rqout)
        return;
    if (rqout->rq) {
        if (rqout->rq->buf) {
            free(rqout->rq->buf);
            rqout->rq->buf = NULL;
        }
        rqout->rq->to = NULL;
        freerq(rqout->rq);
        rqout->rq = NULL;
    }
    rqout->tries = 0;
    memset(&rqout->expiry, 0, sizeof(struct timeval));
}

/* 1 = ok, 0 = request with this id already in queue, -1 error serializing packet*/
int _internal_sendrq(struct server *to, uint8_t id, struct request *rq) {
    if (!to->requests[id].rq) {
        pthread_mutex_lock(to->requests[id].lock);
        if (!to->requests[id].rq) {
            rq->newid = id;
            rq->msg->id = id;
            rq->buflen = radmsg2buf(rq->msg, to->conf->secret, to->conf->secret_len, &rq->buf);
            if (!rq->buf || rq->buflen < 1) {
                pthread_mutex_unlock(to->requests[id].lock);
                debug(DBG_ERR, "sendrq: radmsg2buf failed");
                if (rq->buflen < 1)
                    return rq->buflen;
                else
                    return -1;
            }
            debug(DBG_DBG, "sendrq: inserting packet with id %d in queue for %s", id, to->conf->name);
            to->requests[id].rq = rq;
            pthread_mutex_unlock(to->requests[id].lock);
            return 1;
        }
        pthread_mutex_unlock(to->requests[id].lock);
    }
    return 0;
}

/* 1 = success, 0 = msg format error or no room in queue, -1 malloc error */
int sendrq(struct request *rq) {
    int i, start, result = 0;
    struct server *to;

    pthread_mutex_lock(removeclientrqs_sendrq_freeserver_lock());
    to = rq->to;
    if (!to)
        goto errexit;

    start = to->conf->statusserver == RSP_STATSRV_OFF ? 0 : 1;
    pthread_mutex_lock(&to->newrq_mutex);
    if (start && rq->msg->code == RAD_Status_Server) {
        if ((result = _internal_sendrq(to, 0, rq)) < 1) {
            debug(DBG_INFO, "sendrq: status server already in queue, dropping request");
            goto errexit;
        }
    } else {
        if (!to->nextid)
            to->nextid = start;
        /* might simplify if only try nextid, might be ok */
        for (i = to->nextid; to->requests[i].rq && i < MAX_REQUESTS; i++)
            ;
        if (i == MAX_REQUESTS) {
            for (i = start; to->requests[i].rq && i < to->nextid; i++)
                ;
            if (i == to->nextid) {
                debug(DBG_WARN, "sendrq: no room in queue for server %s, dropping request", to->conf->name);
                goto errexit;
            }
        }
        if (i >= start) /* i is not reserved for statusserver */
            to->nextid = i + 1;

        if ((result = _internal_sendrq(to, i, rq)) < 1) {
            goto errexit;
        }
    }

    if (!to->newrq) {
        to->newrq = 1;
        debug(DBG_DBG, "sendrq: signalling client writer");
        pthread_cond_signal(&to->newrq_cond);
    }

    pthread_mutex_unlock(&to->newrq_mutex);
    pthread_mutex_unlock(removeclientrqs_sendrq_freeserver_lock());
    return 1;

errexit:
    freerq(rq);
    if (to)
        pthread_mutex_unlock(&to->newrq_mutex);
    pthread_mutex_unlock(removeclientrqs_sendrq_freeserver_lock());
    return result;
}

/* 1 = success, 0 = msg format error, -1 malloc error */
int sendreply(struct request *rq) {
    uint8_t first;
    struct client *to = rq->from;

    if (!rq->replybuf)
        rq->replybuflen = radmsg2buf(rq->msg, to->conf->secret, to->conf->secret_len, &rq->replybuf);
    radmsg_free(rq->msg);
    rq->msg = NULL;
    if (!rq->replybuf || rq->replybuflen < 1) {
        freerq(rq);
        debug(DBG_ERR, "sendreply: radmsg2buf failed");
        if (rq->replybuflen < 1)
            return rq->replybuflen;
        else
            return -1;
    }

    pthread_mutex_lock(&to->replyq->mutex);
    first = list_first(to->replyq->entries) == NULL;

    if (!list_push(to->replyq->entries, rq)) {
        pthread_mutex_unlock(&to->replyq->mutex);
        freerq(rq);
        debug(DBG_ERR, "sendreply: malloc failed");
        return 0;
    }

    if (first) {
        debug(DBG_DBG, "signalling server writer");
        pthread_cond_signal(&to->replyq->cond);
    }
    pthread_mutex_unlock(&to->replyq->mutex);
    return 1;
}

struct realm *newrealmref(struct realm *r) {
    if (r) {
        pthread_mutex_lock(&r->refmutex);
        r->refcount++;
        pthread_mutex_unlock(&r->refmutex);
    }
    return r;
}

/* returns with lock on realm */
struct realm *id2realm(struct list *realmlist, char *id) {
    struct list_node *entry;
    struct realm *realm, *subrealm;

    /* need to do locking for subrealms and check subrealm timers */
    for (entry = list_first(realmlist); entry; entry = list_next(entry)) {
        realm = (struct realm *)entry->data;
        if (!regexec(&realm->regex, id, 0, NULL, 0)) {
            pthread_mutex_lock(&realm->mutex);
            if (realm->subrealms) {
                subrealm = id2realm(realm->subrealms, id);
                if (subrealm) {
                    pthread_mutex_unlock(&realm->mutex);
                    return subrealm;
                }
            }
            return newrealmref(realm);
        }
    }
    return NULL;
}

int hasdynamicserver(struct list *srvconfs) {
    struct list_node *entry;
    struct server *server;

    for (entry = list_first(srvconfs); entry; entry = list_next(entry))
        if (((struct clsrvconf *)entry->data)->servers) {
            server = ((struct clsrvconf *)entry->data)->servers;
            pthread_mutex_lock(&server->lock);
            if (server->dynamiclookuparg &&
                server->state != RSP_SERVER_STATE_FAILING) {
                pthread_mutex_unlock(&server->lock);
                return 1;
            }
            pthread_mutex_unlock(&server->lock);
        }
    return 0;
}

/**
 * @brief create a shallow clone of srv (i.e. copy srv, but keep all pointers)
 * if srv->parent is set (srv already is a clone), clone the parent instead.
 * 
 * @param srv
 * @return struct clsrvconf*
 */
static struct clsrvconf *shallowcloneserver(struct clsrvconf *srv) {
    struct clsrvconf *clone;
    clone = malloc(sizeof(struct clsrvconf));
    if (!clone) {
        debug(DBG_ERR, "malloc failed");
        return NULL;
    }
    if (srv->parent) {
        *clone = *srv->parent;
        clone->parent = srv->parent;
    } else {
        *clone = *srv;
        clone->parent = srv;
    }
    clone->shallow = 1;
    return clone;
}

/**
 * @brief internal helper: search for srv in servers and replace value with shallow copy if found.
 * 
 * @param servers
 * @param srv
 * @return 1 if srv was found in servers
 */
static int resetserversubrealm(struct list *servers, struct clsrvconf *srv) {
    struct list_node *entry;

    for (entry = list_first(servers); entry; entry = list_next(entry)) {
        if (entry->data == srv) {
            entry->data = shallowcloneserver(srv);
            return 1;
        }
    }
    return 0;
}

/**
 * @brief internal helper: clear srvconf list, freeing all associated memory
 * 
 * @param srvconfs 
 */
static void clearsrvconflist(struct realm *realm, struct list *srvconfs) {
    struct clsrvconf *srvconf;

    while ((srvconf = list_shift(srvconfs))) {
        if (srvconf->dynamiclookupcommand && !srvconf->servers)
            freeclsrvconf(srvconf);
        freerealm(realm);
    }
    list_destroy(srvconfs);
}

/* helper function, only used by removeserversubrealms() */
void _internal_removeserversubrealms(struct list *realmlist, struct clsrvconf *srv) {
    struct list_node *entry;
    struct realm *realm;

    for (entry = list_first(realmlist); entry;) {
        realm = newrealmref((struct realm *)entry->data);
        /* might remove entry from the list, so determine next entry now */
        entry = list_next(entry);
        pthread_mutex_lock(&realm->mutex);

        if (resetserversubrealm(realm->srvconfs, srv) |
            resetserversubrealm(realm->accsrvconfs, srv)) {

            /* remove subrealm if no dynamic servers left */
            if (!hasdynamicserver(realm->srvconfs) && !hasdynamicserver(realm->accsrvconfs)) {
                clearsrvconflist(realm, realm->srvconfs);
                realm->srvconfs = NULL;

                clearsrvconflist(realm, realm->accsrvconfs);
                realm->accsrvconfs = NULL;

                list_removedata(realmlist, realm);
                debug(DBG_DBG, "removeserversubrealms: removing expired subrealm %s", realm->name);
            }
        }
        pthread_mutex_unlock(&realm->mutex);
        freerealm(realm);
    }
}

/**
 * @brief remove an active server from a subrealm
 * After completion, the caller has the only reference to srv and is responsible for freeing it.
 * The subrealm the server belonged to might be freed if there are no dynamic servers left, and
 * with it all srvconfs. 
 * 
 * @param realmlist the realmlist from which to remove the server
 * @param srv the server to remove
 */
void removeserversubrealms(struct list *realmlist, struct clsrvconf *srv) {
    struct list_node *entry;
    struct realm *realm;

    for (entry = list_first(realmlist); entry; entry = list_next(entry)) {
        realm = (struct realm *)entry->data;
        pthread_mutex_lock(&realm->mutex);
        if (realm->subrealms) {
            _internal_removeserversubrealms(realm->subrealms, srv);
            if (!list_first(realm->subrealms)) {
                list_destroy(realm->subrealms);
                realm->subrealms = NULL;
            }
        }
        pthread_mutex_unlock(&realm->mutex);
    }
}

int rewriteusername(struct request *rq, struct tlv *attr) {
    int result = 0;

    char *orig = (char *)tlv2str(attr);
    if (!orig)
        return -1;
    if ((result = dorewritemodattr(attr, rq->from->conf->rewriteusername)) < 1) {
        free(orig);
        return result;
    }
    if (strlen(orig) != attr->l || memcmp(orig, attr->v, attr->l))
        rq->origusername = (char *)orig;
    else
        free(orig);
    return 1;
}

void addttlattr(struct radmsg *msg, uint32_t *attrtype, uint8_t addttl) {
    uint8_t ttl[4];
    struct tlv *attr;

    memset(ttl, 0, 4);
    ttl[3] = addttl;

    if (attrtype[1] == 256) { /* not vendor */
        attr = maketlv(attrtype[0], 4, ttl);
        if (attr && !radmsg_add(msg, attr, 0))
            freetlv(attr);
    } else {
        attr = maketlv(attrtype[1], 4, ttl);
        if (attr)
            addvendorattr(msg, attrtype[0], attr);
    }
}

int decttl(uint8_t l, uint8_t *v) {
    int i;

    if (l == 0)
        return 0;

    i = l - 1;
    if (v[i]) {
        if (--v[i--])
            return 1;
        while (i >= 0 && !v[i])
            i--;
        return i >= 0;
    }
    for (i--; i >= 0 && !v[i];)
        i--;
    if (i < 0)
        return 0;
    v[i]--;
    while (++i < l)
        v[i] = 255;
    return 1;
}

/* returns -1 if no ttl, 0 if exceeded, 1 if ok */
int checkttl(struct radmsg *msg, uint32_t *attrtype) {
    uint8_t alen, *subattrs;
    struct tlv *attr;
    struct list_node *node;
    uint32_t vendor;
    int sublen;

    if (attrtype[1] == 256) { /* not vendor */
        attr = radmsg_gettype(msg, attrtype[0]);
        if (attr)
            return decttl(attr->l, attr->v);
    } else
        for (node = list_first(msg->attrs); node; node = list_next(node)) {
            attr = (struct tlv *)node->data;
            if (attr->t != RAD_Attr_Vendor_Specific || attr->l <= 4)
                continue;
            memcpy(&vendor, attr->v, 4);
            if (ntohl(vendor) != attrtype[0])
                continue;
            sublen = attr->l - 4;
            subattrs = attr->v + 4;
            if (!attrvalidate(subattrs, sublen))
                continue;
            while (sublen > 1) {
                if (ATTRTYPE(subattrs) == attrtype[1])
                    return decttl(ATTRVALLEN(subattrs), ATTRVAL(subattrs));
                alen = ATTRLEN(subattrs);
                sublen -= alen;
                subattrs += alen;
            }
        }
    return -1;
}

void char2hex(char *h, unsigned char c) {
    static const char hexdigits[] = {'0', '1', '2', '3', '4', '5', '6', '7',
                                     '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
    h[0] = hexdigits[c / 16];
    h[1] = hexdigits[c % 16];
    return;
}

uint8_t *radattr2ascii(struct tlv *attr) {
    int i, l;
    uint8_t *a, *d;

    if (!attr)
        return NULL;

    l = attr->l;
    for (i = 0; i < attr->l; i++)
        if (attr->v[i] < 32 || attr->v[i] > 126)
            l += 2;
    if (l == attr->l)
        return (uint8_t *)stringcopy((char *)attr->v, attr->l);

    a = malloc(l + 1);
    if (!a)
        return NULL;

    d = a;
    for (i = 0; i < attr->l; i++)
        if (attr->v[i] < 32 || attr->v[i] > 126) {
            *d++ = '%';
            char2hex((char *)d, attr->v[i]);
            d += 2;
        } else
            *d++ = attr->v[i];
    *d = '\0';
    return a;
}

void replylog(struct radmsg *msg, struct server *server, struct request *rq) {
    uint8_t *username, *logusername = NULL, *stationid, *replymsg, *tmpmsg;
    uint8_t *operatorname, *cui;
    char *servername;
    uint8_t level = DBG_NOTICE;
    char tmp[INET6_ADDRSTRLEN], logstationid[128] = {0};

    servername = server ? server->conf->name : "_self_";
    username = radattr2ascii(radmsg_gettype(rq->msg, RAD_Attr_User_Name));
    if (username) {
        logusername = options.logfullusername ? username : (uint8_t *)strchr((char *)username, '@');
    }
    stationid = radattr2ascii(radmsg_gettype(rq->msg, RAD_Attr_Calling_Station_Id));
    if (stationid) {
        snprintf((char *)logstationid, sizeof(logstationid), " stationid ");
        switch (options.log_mac) {
        case RSP_MAC_VENDOR_HASHED:
        case RSP_MAC_VENDOR_KEY_HASHED:
            memcpy(logstationid + 11, stationid, 9);
            fticks_hashmac((uint8_t *)stationid, options.log_mac == RSP_MAC_VENDOR_KEY_HASHED ? options.log_key : NULL, 65, (uint8_t *)logstationid + 20);
            break;
        case RSP_MAC_FULLY_HASHED:
        case RSP_MAC_FULLY_KEY_HASHED:
            fticks_hashmac((uint8_t *)stationid, options.log_mac == RSP_MAC_FULLY_KEY_HASHED ? options.log_key : NULL, 65, (uint8_t *)logstationid + 11);
            break;
        case RSP_MAC_STATIC:
            snprintf(logstationid + 11, sizeof(logstationid) - 11, "undisclosed");
            break;
        case RSP_MAC_ORIGINAL:
        default:
            snprintf(logstationid + 11, sizeof(logstationid) - 11, "%s", (char *)stationid);
        }
        free(stationid);
    }
    cui = radattr2ascii(radmsg_gettype(msg, RAD_Attr_CUI));
    if (cui) {
        if (asprintf((char **)&tmpmsg, " cui %s", cui) >= 0) {
            free(cui);
            cui = tmpmsg;
        }
    }
    operatorname = radattr2ascii(radmsg_gettype(rq->msg, RAD_Attr_Operator_Name));
    if (operatorname) {
        if (asprintf((char **)&tmpmsg, " operator %s", operatorname) >= 0) {
            free(operatorname);
            operatorname = tmpmsg;
        }
    }
    replymsg = radattr2ascii(radmsg_gettype(msg, RAD_Attr_Reply_Message));
    if (replymsg) {
        if (asprintf((char **)&tmpmsg, " (%s)", replymsg) >= 0) {
            free(replymsg);
            replymsg = tmpmsg;
        }
    }

    if (msg->code == RAD_Access_Accept || msg->code == RAD_Access_Reject || msg->code == RAD_Accounting_Response) {
        if (msg->code == RAD_Accounting_Response)
            level = DBG_INFO;
        if (logusername) {
            debug(level, "%s for user %s%s%s from %s%s to %s (%s)%s",
                  radmsgtype2string(msg->code), logusername, logstationid, cui ? (char *)cui : "",
                  servername, replymsg ? (char *)replymsg : "", rq->from->conf->name,
                  addr2string(rq->from->addr, tmp, sizeof(tmp)), operatorname ? (char *)operatorname : "");
        } else {
            debug(level, "%s (response to %s) from %s to %s (%s)", radmsgtype2string(msg->code),
                  radmsgtype2string(rq->msg->code), servername,
                  rq->from->conf->name, addr2string(rq->from->addr, tmp, sizeof(tmp)));
        }
    } else if (msg->code == RAD_Access_Request) {
        debug(level, "missing response to %s for user %s%s from %s (%s) to %s",
              radmsgtype2string(msg->code), logusername, logstationid,
              rq->from->conf->name, addr2string(rq->from->addr, tmp, sizeof(tmp)), servername);
    } else if (msg->code == RAD_Protocol_Error) {
        struct tlv *cause = radmsg_gettype(msg, RAD_Attr_Error_Cause);
        struct tlv *origcodeattr = radmsg_getexttype(msg, RAD_ExtAttr_Original_Packet_Code);
        uint32_t origcode;
        memcpy(&origcode, origcodeattr->v + 1, sizeof(uint32_t));
        origcode = ntohl(origcode);
        debug(level, "%s %d %s (response to %s) from %s to %s (%s)", radmsgtype2string(msg->code),
              tlv2longint(cause), attrval2strdict(cause), radmsgtype2string(origcode),
              servername, rq->from->conf->name, addr2string(rq->from->addr, tmp, sizeof(tmp)));
    }
    free(username);
    free(cui);
    free(operatorname);
    free(replymsg);
}

void respond(struct request *rq, uint8_t code, struct tlv *addattr,
             int add_msg_auth) {
    struct radmsg *msg;
    struct tlv *attr;
    char tmp[INET6_ADDRSTRLEN];

    msg = radmsg_init(code, rq->rqid, rq->rqauth);
    if (!msg) {
        debug(DBG_ERR, "respond: malloc failed");
        goto errexit;
    }

    if (add_msg_auth) {
        attr = maketlv(RAD_Attr_Message_Authenticator, 16, NULL);
        if (!attr || !radmsg_add(msg, attr, 1)) {
            freetlv(attr);
            debug(DBG_ERR, "respond: malloc failed");
            goto errexit;
        }
    }
    if (addattr && !radmsg_add(msg, addattr, 0)) {
        debug(DBG_ERR, "respond: malloc failed");
        goto errexit;
    }
    if (radmsg_copy_attrs(msg, rq->msg, RAD_Attr_Proxy_State) < 0)
        debug(DBG_ERR, "respond: unable to copy all Proxy-State attributes");

    replylog(msg, NULL, rq);
    debug(DBG_DBG, "respond: sending %s (id %d) to %s (%s)", radmsgtype2string(msg->code), msg->id, rq->from->conf->name, addr2string(rq->from->addr, tmp, sizeof(tmp)));

    radmsg_free(rq->msg);
    rq->msg = msg;
    if (sendreply(newrqref(rq)) < 1)
        debug(DBG_ERR, "respond: sending %s (id %d) to %s (%s) failed", radmsgtype2string(msg->code), msg->id, rq->from->conf->name, addr2string(rq->from->addr, tmp, sizeof(tmp)));
    return;

errexit:
    radmsg_free(msg);
    freetlv(addattr);
}

void respondprotoerror(struct request *rq, uint32_t errcause) {
    struct radmsg *msg;
    uint32_t origcode = htonl(rq->msg->code);
    struct tlv *causeattr;
    char tmp[INET6_ADDRSTRLEN];

    if (!rq->from->conf->protocolerror)
        return;

    if (rq->msg->code == RAD_Access_Request && rq->from->conf->type == RAD_UDP && rq->msg->authstate != RSP_RADMSG_MSGAUTH_VALID)
        return;

    msg = radmsg_init(RAD_Protocol_Error, rq->rqid, rq->rqauth);
    if (!msg) {
        debug(DBG_ERR, "respondprotoerror: malloc failed");
        return;
    }

    if (!radmsg_add(msg, maketlv(RAD_Attr_Message_Authenticator, 16, NULL), 1)) {
        debug(DBG_ERR, "respondprotoerror: failed to add message authenticator");
        goto errexit;
    }

    if (!radmsg_add(msg, makeexttlv(RAD_ExtAttr_Original_Packet_Code, sizeof(uint32_t), &origcode), 0)) {
        debug(DBG_ERR, "respondprotoerror: failed to add original packet code");
        goto errexit;
    }

    if (!(causeattr = maketlvlongint(RAD_Attr_Error_Cause, errcause)) || !radmsg_add(msg, causeattr, 0)) {
        debug(DBG_ERR, "respondprotoerror: failed to add error cause");
        goto errexit;
    }

    if (radmsg_copy_attrs(msg, rq->msg, RAD_Attr_Proxy_State) < 0) {
        debug(DBG_ERR, "respond: unable to copy all Proxy-State attributes");
        goto errexit;
    }

    debug(DBG_DBG, "respondprotoerror: sending Protocol-Error (id %d, code %d, cause %d %s) to %s (%s)", msg->id, rq->msg->code, errcause, attrval2strdict(causeattr), rq->from->conf->name, addr2string(rq->from->addr, tmp, sizeof(tmp)));

    radmsg_free(rq->msg);
    rq->msg = msg;
    if (sendreply(newrqref(rq)) < 1)
        debug(DBG_ERR, "respondprotoerror: sending Protocol-Error (id %d, code %d, cause %d %s) to %s (%s) failed", msg->id, rq->msg->code, errcause, attrval2strdict(causeattr), rq->from->conf->name, addr2string(rq->from->addr, tmp, sizeof(tmp)));
    return;

errexit:
    radmsg_free(msg);
}

struct clsrvconf *choosesrvconf(struct list *srvconfs) {
    struct list_node *entry;
    struct clsrvconf *server, *best = NULL, *first = NULL;
    uint8_t bestlostrqs = MAX_LOSTRQS;

    for (entry = list_first(srvconfs); entry; entry = list_next(entry)) {
        server = (struct clsrvconf *)entry->data;
        pthread_mutex_lock(server->lock);
        if (!server->servers) { // && server->dynamiclookupcommand) {
            pthread_mutex_unlock(server->lock);
            return server;
        }

        pthread_mutex_lock(&server->servers->lock);
        if (server->servers->state == RSP_SERVER_STATE_FAILING) {
            pthread_mutex_unlock(&server->servers->lock);
            pthread_mutex_unlock(server->lock);
            continue;
        }
        if (!first)
            first = server;
        if (server->servers->state == RSP_SERVER_STATE_STARTUP || server->servers->state == RSP_SERVER_STATE_RECONNECTING) {
            pthread_mutex_unlock(&server->servers->lock);
            pthread_mutex_unlock(server->lock);
            continue;
        }
        if (!server->servers->lostrqs) {
            pthread_mutex_unlock(&server->servers->lock);
            pthread_mutex_unlock(server->lock);
            return server;
        }
        if (!best) {
            best = server;
            bestlostrqs = server->servers->lostrqs;
            pthread_mutex_unlock(&server->servers->lock);
            pthread_mutex_unlock(server->lock);
            continue;
        }
        if (server->servers->lostrqs < bestlostrqs)
            best = server;
        pthread_mutex_unlock(&server->servers->lock);
        pthread_mutex_unlock(server->lock);
    }
    /* if the best server has max lost requests, any other selectable server has too. To give
     * everyone another chance for selection by reducing lost requests. */
    if (best && bestlostrqs >= MAX_LOSTRQS)
        for (entry = list_first(srvconfs); entry; entry = list_next(entry)) {
            pthread_mutex_lock(&((struct clsrvconf *)entry->data)->servers->lock);
            if (((struct clsrvconf *)entry->data)->servers->lostrqs >= MAX_LOSTRQS)
                ((struct clsrvconf *)entry->data)->servers->lostrqs = MAX_LOSTRQS - 1;
            pthread_mutex_unlock(&((struct clsrvconf *)entry->data)->servers->lock);
        }

    return best ? best : first;
}

/* returns with lock on realm, protects from server changes while in use by radsrv/sendrq */
struct server *findserver(struct realm **realm, struct tlv *username, uint8_t acc) {
    struct clsrvconf *srvconf;
    struct realm *subrealm;
    struct server *server = NULL;
    char *id = (char *)tlv2str(username);

    if (!id)
        return NULL;
    /* returns with lock on realm */
    *realm = id2realm(realms, id);
    if (!*realm)
        goto exit;
    debug(DBG_DBG, "found matching realm: %s", (*realm)->name);
    srvconf = choosesrvconf(acc ? (*realm)->accsrvconfs : (*realm)->srvconfs);
    if (srvconf && !(*realm)->parent && !srvconf->servers && srvconf->dynamiclookupcommand) {
        subrealm = adddynamicrealmserver(*realm, id);
        if (subrealm) {
            pthread_mutex_lock(&subrealm->mutex);
            pthread_mutex_unlock(&(*realm)->mutex);
            freerealm(*realm);
            *realm = subrealm;
            debug(DBG_DBG, "added realm: %s", (*realm)->name);
            srvconf = choosesrvconf(acc ? (*realm)->accsrvconfs : (*realm)->srvconfs);
            debug(DBG_DBG, "found conf for new realm: %s", srvconf->name);
        }
    } else if (srvconf && !srvconf->servers) {
        if (addserver(srvconf, (*realm)->name)) {
            srvconf = choosesrvconf(acc ? (*realm)->accsrvconfs : (*realm)->srvconfs);
            debug(DBG_DBG, "found conf for realm: %s", srvconf->name);
        }
    }
    if (srvconf) {
        debug(DBG_DBG, "found matching conf: %s", srvconf->name);
        server = srvconf->servers;
    }

exit:
    free(id);
    return server;
}

struct request *newrequest(void) {
    struct request *rq;

    rq = malloc(sizeof(struct request));
    if (!rq) {
        debug(DBG_ERR, "newrequest: malloc failed");
        return NULL;
    }
    memset(rq, 0, sizeof(struct request));
    rq->refcount = 1;
    pthread_mutex_init(&rq->refmutex, NULL);
    gettimeofday(&rq->created, NULL);
    return rq;
}

static void
purgedupcache(struct client *client) {
    struct request *r;
    struct list_node *node, *next;
    struct timeval now;
    int i;

    gettimeofday(&now, NULL);
    for (i = 0; i < MAX_REQUESTS; i++) {
        r = client->rqs[i];
        if (r && now.tv_sec - r->created.tv_sec > r->from->conf->dupinterval) {
            removeclientrq(client, i);
        }
    }
    /* purged requests a reverse coa no longer holds */
    pthread_mutex_lock(removeclientrqs_sendrq_freeserver_lock());
    if (client->reverse_coa_origins) {
        for (node = list_first(client->reverse_coa_origins); node; node = next) {
            next = list_next(node);
            r = (struct request *)node->data;
            if (!rq_referenced(r)) {
                list_removedata(client->reverse_coa_origins, r);
                freerq(r);
            }
        }
    }
    pthread_mutex_unlock(removeclientrqs_sendrq_freeserver_lock());
}

int addclientrq(struct request *rq) {
    struct request *r;
    struct timeval now;
    char tmp[INET6_ADDRSTRLEN];

    r = rq->from->rqs[rq->rqid];
    if (r) {
        if (!memcmp(rq->rqauth, r->rqauth, 16)) {
            gettimeofday(&now, NULL);
            if (now.tv_sec - r->created.tv_sec < r->from->conf->dupinterval) {
                if (r->replybuf) {
                    debug(DBG_INFO, "addclientrq: already sent reply to request with id %d from %s, resending", rq->rqid, addr2string(r->from->addr, tmp, sizeof(tmp)));
                    if (sendreply(newrqref(r)) < 1)
                        debug(DBG_ERR, "addclientrq: resending prevous reply failed. This should never happen and is likel a bug");
                } else
                    debug(DBG_INFO, "addclientrq: already got request with id %d from %s, ignoring", rq->rqid, addr2string(r->from->addr, tmp, sizeof(tmp)));
                return 0;
            }
        }
        removeclientrq(rq->from, rq->rqid);
    }
    rq->from->rqs[rq->rqid] = newrqref(rq);
    return 1;
}

void rmclientrq(struct request *rq, uint8_t id) {
    struct request *r;

    r = rq->from->rqs[id];
    if (r) {
        rq->from->rqs[id] = NULL;
        rq->from = NULL;
        freerq(r);
    }
}

static void log_accounting_resp(struct client *from, struct radmsg *msg, char *user) {
    char tmp[INET6_ADDRSTRLEN];
    const char *status_type = attrval2strdict(radmsg_gettype(msg, RAD_Attr_Acct_Status_Type));
    char *nas_ip_address = tlv2ipv4addr(radmsg_gettype(msg, RAD_Attr_NAS_IP_Address));
    char *framed_ip_address = tlv2ipv4addr(radmsg_gettype(msg, RAD_Attr_Framed_IP_Address));

    time_t event_timestamp_i = tlv2longint(radmsg_gettype(msg, RAD_Attr_Event_Timestamp));
    char event_timestamp[32]; /* timestamp should be at most 21 bytes, leave a few spare */

    uint8_t *session_id = radattr2ascii(radmsg_gettype(msg, RAD_Attr_Acct_Session_Id));
    uint8_t *called_station_id = radattr2ascii(radmsg_gettype(msg, RAD_Attr_Called_Station_Id));
    uint8_t *calling_station_id = radattr2ascii(radmsg_gettype(msg, RAD_Attr_Calling_Station_Id));
    const char *terminate_cause = attrval2strdict(radmsg_gettype(msg, RAD_Attr_Acct_Terminate_Cause));

    strftime(event_timestamp, sizeof(event_timestamp), "%FT%TZ", gmtime(&event_timestamp_i));

    debug(DBG_NOTICE, "Accounting %s (id %d) at %s from client %s (%s): { SID=%s, User-Name=%s, Ced-S-Id=%s, Cing-S-Id=%s, NAS-IP=%s, Framed-IP=%s, Sess-Time=%u, In-Packets=%u, In-Octets=%u, Out-Packets=%u, Out-Octets=%u, Terminate-Cause=%s }",
          status_type ? status_type : "UNKNOWN",
          msg->id,
          event_timestamp_i ? event_timestamp : "UNKNOWN",
          from->conf->name,
          addr2string(from->addr, tmp, sizeof(tmp)),

          session_id ? session_id : (uint8_t *)"",
          user,
          called_station_id ? called_station_id : (uint8_t *)"",
          calling_station_id ? calling_station_id : (uint8_t *)"",
          nas_ip_address ? nas_ip_address : "0.0.0.0",
          framed_ip_address ? framed_ip_address : "0.0.0.0",
          tlv2longint(radmsg_gettype(msg, RAD_Attr_Acct_Session_Time)),
          tlv2longint(radmsg_gettype(msg, RAD_Attr_Acct_Input_Packets)),
          tlv2longint(radmsg_gettype(msg, RAD_Attr_Acct_Input_Octets)),
          tlv2longint(radmsg_gettype(msg, RAD_Attr_Acct_Output_Packets)),
          tlv2longint(radmsg_gettype(msg, RAD_Attr_Acct_Output_Octets)),
          terminate_cause ? terminate_cause : "");
    free(framed_ip_address);
    free(nas_ip_address);
    free(session_id);
    free(called_station_id);
    free(calling_station_id);
}

/**
 * @brief ensure msg contains a message-authenticator as the first attrbute
 * 
 * @param msg 
 * @return 1 if ok, 0 if failed (i.e. memory allocation error)
 */
int ensuremsgauthfront(struct radmsg *msg) {
    static uint8_t msgauth[] = {RAD_Attr_Message_Authenticator, 0};

    dorewriterm(msg, msgauth, NULL, 0);
    if (!radmsg_add(msg, maketlv(RAD_Attr_Message_Authenticator, 16, NULL), 1)) {
        debug(DBG_WARN, "ensuremsgauthfront: failed to add message-authenticator");
        return 0;
    }
    return 1;
}

/**
 * @brief whether RequireMessageAuthenticator or RequireMessageAuthenticatorProxy applies to msg
 *
 * Only an Access-Request on UDP or TCP. A CoA-Request or Disconnect-Request may carry a
 * Message-Authenticator (rfc 5176 section 3.4) and it is verified when present, but it is
 * not required.
 */
int msgauthrequired(const struct clsrvconf *conf, struct radmsg *msg) {
    if (conf->type != RAD_UDP && conf->type != RAD_TCP)
        return 0;
    if (msg->code != RAD_Access_Request)
        return 0;
    if (conf->reqmsgauth)
        return 1;
    return conf->reqmsgauthproxy && radmsg_gettype(msg, RAD_Attr_Proxy_State) != NULL;
}

/**
 * @brief reencrypts the obfuscated attributes of a request forwarded from one secret to another
 *
 * A CoA-Request or Disconnect-Request has no random Request Authenticator: it is computed over
 * the packet like an Accounting-Request's (rfc 5176 section 2.3), so Tunnel-Password and the
 * MS-MPPE keys (rfc 5176 section 3.6) are obfuscated with sixteen zero octets in its place, as
 * FreeRADIUS does. Other requests use the Request Authenticator received and the one sent.
 */
int recryptrequestattrs(struct radmsg *msg, struct clsrvconf *from, struct clsrvconf *to, uint8_t *rqauth) {
    uint8_t zeroauth[16] = {0};

    if (IS_COA_REQUEST(msg->code))
        return recryptattrs(msg->attrs, from->secret, from->secret_len, to->secret, to->secret_len, zeroauth, zeroauth);
    return recryptattrs(msg->attrs, from->secret, from->secret_len, to->secret, to->secret_len, rqauth, msg->auth);
}

/* Called from server readers, handling incoming requests from
 * clients. */
/* returns 0 if validation/authentication fails, else 1 */
int radsrv(struct request *rq) {
    struct radmsg *msg = NULL;
    struct tlv *attr;
    uint8_t *userascii = NULL;
    struct realm *realm = NULL;
    struct server *to = NULL;
    struct client *from = rq->from;
    int ttlres, result;
    char tmp[INET6_ADDRSTRLEN];
    uint8_t rqauth[16], *rqauthp = NULL;

    /* a reverse coa response is verified against the request we sent; one that answers
       nothing in flight (late, repeated, unsolicited) is dropped here, as a decode
       failure below would close a tls client's connection */
    if (lookup_reverse_coa_rqauth(from, rq->buf, rq->buflen, rqauth))
        rqauthp = rqauth;
    else if (rq->buflen >= 2 && IS_COA_RESPONSE(rq->buf[0])) {
        debug_limit(DBG_INFO, "radsrv: %s (id %d) from %s (%s) answers no reverse coa request in flight, ignoring",
                    radmsgtype2string(rq->buf[0]), rq->buf[1], from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
        freerq(rq);
        return 1;
    }
    msg = buf2radmsg(rq->buf, rq->buflen, from->conf->secret, from->conf->secret_len, rqauthp);

    if (!msg) {
        debug_limit(DBG_NOTICE, "radsrv: message decode error (code %d, id %d ?) from %s (%s)",
                    rq->buf[0], rq->buf[1], from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
        radmsg_free(msg);
        freerq(rq);
        return 0;
    }
    memset(rq->buf, 0, rq->buflen);
    free(rq->buf);
    rq->buf = NULL;

    switch (msg->authstate) {
    case RSP_RADMSG_INVALID:
        if (rqauthp) {
            /* a reverse coa response that fails validation is dropped and the connection stays
               open (radiusdtls-bis section 3.12); the request in flight expires on its own */
            debug_limit(DBG_WARN, "radsrv: invalid response-authenticator or message-authenticator in %s (id %d) from %s (%s), ignoring",
                        radmsgtype2string(msg->code), msg->id, from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
            radmsg_free(msg);
            freerq(rq);
            return 1;
        }
        /* fallthrough */
    case RSP_RADMSG_MSGAUTH_INVALID:
        debug_limit(DBG_WARN, "radsrv: invalid %s in %s (id %d) from server %s",
                    RSP_RADMSG_MSGAUTH_INVALID ? "message-authenticator" : "request-authenticator",
                    radmsgtype2string(msg->code), msg->id, from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
        radmsg_free(msg);
        freerq(rq);
        return 0;
    case RSP_RADMSG_VALID:
    case RSP_RADMSG_MSGAUTH_VALID:
        break;
    case RSP_RADMSG_AUTH_UNKNOWN:
    default:
        debug_limit(DBG_ERR, "radsrv: unknown/unhandled authenticator state, this is likely a bug!");
        radmsg_free(msg);
        freerq(rq);
        return 0;
    }

    rq->msg = msg;
    rq->rqid = msg->id;
    memcpy(rq->rqauth, msg->auth, 16);

    debug(DBG_DBG, "radsrv: code %d, id %d", msg->code, msg->id);

    if (IS_COA_RESPONSE(msg->code)) {
        forward_coa_response(from, msg);
        goto exit;
    }

    if (msg->code != RAD_Access_Request && msg->code != RAD_Status_Server && msg->code != RAD_Accounting_Request &&
        !IS_COA_REQUEST(msg->code)) {
        debug_limit(DBG_INFO, "radsrv: server currently accepts only access-requests, accounting-requests, coa/disconnect-requests and status-server, ignoring %s (code %d, id %d) from %s (%s)", radmsgtype2string(msg->code), msg->code, msg->id, from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
        if (from->conf->type != RAD_UDP)
            respondprotoerror(rq, RAD_Err_Unsupported_Extension);
        goto exit;
    }

    purgedupcache(from);
    if (!addclientrq(rq))
        goto exit;

    if (msg->code == RAD_Status_Server) {
        respond(rq, RAD_Access_Accept, NULL, 1);
        goto exit;
    }

    /* rfc 8559 4.3.1: a coa request from a client that is not a known dynamic
       authorization client is refused with the same code as an unroutable one */
    if (IS_COA_REQUEST(msg->code) && !from->conf->accept_coa) {
        debug_limit(DBG_INFO, "radsrv: %s (id %d) from %s (%s) refused, acceptCoA not enabled",
                    radmsgtype2string(msg->code), msg->id, from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
        respond(rq, coa_nak_code(msg->code), make_error_cause_tlv(RAD_Err_Request_Not_Routable), 1);
        goto exit;
    }

    if (msgauthrequired(from->conf, msg) && msg->authstate != RSP_RADMSG_MSGAUTH_VALID) {
        debug_limit(DBG_INFO, "radsrv: ignoring request from client %s (%s), missing required Message-Authenticator", from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
        goto exit;
    }

    /* rfc 5176 6.3: the same window as duplicate detection */
    if (IS_COA_REQUEST(msg->code) && from->conf->dupinterval &&
        !event_timestamp_fresh(radmsg_gettype(msg, RAD_Attr_Event_Timestamp), from->conf->dupinterval)) {
        debug_limit(DBG_NOTICE, "radsrv: stale event-timestamp in %s (id %d) from %s (%s), ignoring",
                    radmsgtype2string(msg->code), msg->id, from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
        goto exit;
    }

    if (options.verifyeap &&
        msg->code == RAD_Access_Request && !verifyeapformat(msg)) {
        debug_limit(DBG_WARN, "radsrv: eap format error from %s (%s), forcing access-reject", from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
        respond(rq, RAD_Access_Reject, NULL, 1);
        goto exit;
    }

    if (from->conf->rewritein && (result = dorewrite(msg, from->conf->rewritein)) < 1) {
        if (result == 0) {
            debug_limit(DBG_NOTICE, "radsrv: rewrite %s results in invalid attribute(s) from %s (%s)", from->conf->rewritein->confname, from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
            respondprotoerror(rq, RAD_Err_Other_Proxy_Processing_Error);
            goto exit;
        } else {
            debug(DBG_WARN, "radsrv: rewrite malloc failed, ignoring request");
            goto rmclrqexit;
        }
    }

    ttlres = checkttl(msg, options.ttlattrtype);
    if (!ttlres) {
        debug_limit(DBG_NOTICE, "radsrv: error in request from client %s (%s), ttl exceeded", from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
        respondprotoerror(rq, RAD_Err_Request_Not_Routable);
        goto exit;
    }

    if (IS_COA_REQUEST(msg->code)) {
        int nasmismatch;

        to = findcoaserver(realms, &realm, msg, &nasmismatch);
        if (!to) {
            /* no coaServer takes it, the reverse coa routes only if the client may use them */
            int errorcause = nasmismatch ? RAD_Err_NAS_Identification_Mismatch
                             : from->conf->reverse_coa_fallback ? route_reverse_coa_from_client(rq)
                                                                : RAD_Err_Request_Not_Routable;
            if (!errorcause) {
                debug(DBG_INFO, "radsrv: %s (id %d) from %s (%s) sent down a reverse coa route",
                      radmsgtype2string(msg->code), msg->id, from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
                goto exit;
            }
            debug_limit(DBG_INFO, "radsrv: no route for %s (id %d) from %s (%s), Error-Cause %d",
                        radmsgtype2string(msg->code), msg->id, from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)), errorcause);
            respond(rq, coa_nak_code(msg->code), make_error_cause_tlv(errorcause), 1);
            goto exit;
        }
    } else {
        attr = radmsg_gettype(msg, RAD_Attr_User_Name);
        if (!attr) {
            if (msg->code == RAD_Accounting_Request)
                respond(rq, RAD_Accounting_Response, NULL, 0);
            else {
                debug_limit(DBG_NOTICE, "radsrv: error in access request from %s (%s), no username attribute", from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
                respondprotoerror(rq, RAD_Err_Request_Not_Routable);
            }
            goto exit;
        }

        if (from->conf->rewriteusername && (result = rewriteusername(rq, attr)) < 1) {
            if (result == 0) {
                debug_limit(DBG_NOTICE, "radsrv: username rewrite results in invalid attribute from %s (%s)", from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
                respondprotoerror(rq, RAD_Err_Other_Proxy_Processing_Error);
            } else {
                debug(DBG_WARN, "radsrv: username malloc failed, ignoring request");
                goto rmclrqexit;
            }
        }

        /* converty any non printable ascii character to hexencoding for logging */
        userascii = radattr2ascii(attr);
        if (!userascii)
            goto rmclrqexit;
        debug(DBG_INFO, "radsrv: got %s (id %d) with username: %s from client %s (%s)", radmsgtype2string(msg->code), msg->id, userascii, from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));

        /* will return with lock on the realm */
        to = findserver(&realm, attr, msg->code == RAD_Accounting_Request);
        if (!realm) {
            debug_limit(DBG_INFO, "radsrv: realm %s not found, don't know where to send it", userascii);
            respondprotoerror(rq, RAD_Err_Request_Not_Routable);
            goto exit;
        }

        if (!to) {
            if (realm->message && msg->code == RAD_Access_Request) {
                respond(rq, RAD_Access_Reject, maketlv(RAD_Attr_Reply_Message, strlen(realm->message), realm->message), 1);
            } else if (realm->accresp && msg->code == RAD_Accounting_Request) {
                if (realm->acclog)
                    log_accounting_resp(from, msg, (char *)userascii);
                respond(rq, RAD_Accounting_Response, NULL, 0);
            } else {
                debug_limit(DBG_INFO, "radsrv: no servers configured for realm %s (from client %s (%s))", realm->name, from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
                respondprotoerror(rq, RAD_Err_Request_Not_Routable);
            }
            goto exit;
        }
    }

    if ((to->conf->loopprevention == 1 || (to->conf->loopprevention == UCHAR_MAX && options.loopprevention == 1)) &&
        !strcmp(from->conf->name, to->conf->name)) {
        debug_limit(DBG_WARN, "radsrv: Loop prevented, not forwarding request from client %s (%s) to server %s",
                    from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)), to->conf->name);
        respondprotoerror(rq, RAD_Err_Request_Not_Routable);
        goto exit;
    }

    /* If there is a CHAP-Password attribute but no CHAP-Challenge
     * one, create a CHAP-Challenge containing the Request
     * Authenticator because that's what the CHAP-Password is based
     * on. */
    if (!IS_COA_REQUEST(msg->code)) {
        attr = radmsg_gettype(msg, RAD_Attr_CHAP_Password);
        if (attr) {
            debug(DBG_DBG, "%s: found CHAP-Password with value length %d", __func__,
                  attr->l);
            attr = radmsg_gettype(msg, RAD_Attr_CHAP_Challenge);
            if (attr == NULL) {
                debug(DBG_DBG, "%s: no CHAP-Challenge found, creating one", __func__);
                attr = maketlv(RAD_Attr_CHAP_Challenge, 16, msg->auth);
                if (attr == NULL || radmsg_add(msg, attr, 0) != 1) {
                    debug(DBG_ERR, "%s: adding CHAP-Challenge failed, "
                                   "CHAP-Password request dropped",
                          __func__);
                    freetlv(attr);
                    goto rmclrqexit;
                }
            }
        }
    }

    /* Create new Request Authenticator. */
    if (msg->code == RAD_Access_Request && !RAND_bytes(msg->auth, 16)) {
        debug(DBG_WARN, "radsrv: failed to generate random auth");
        goto rmclrqexit;
    }

#ifdef DEBUG
    printfchars(NULL, "auth", "%02x ", msg->auth, 16);
#endif

    if ((result = recryptrequestattrs(msg, from->conf, to->conf, rq->rqauth)) < 1) {
        if (result == 0) {
            debug_limit(DBG_NOTICE, "radsrv: reencrypting passwords failed, invalid attribute(s) from %s (%s) to %s", from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)), to->conf->name);
            respondprotoerror(rq, RAD_Err_Other_Proxy_Processing_Error);
            goto exit;
        } else {
            debug(DBG_WARN, "radsrv: reencrypting passwords failed");
            goto rmclrqexit;
        }
    }

    if (to->conf->rewriteout && (result = dorewrite(msg, to->conf->rewriteout)) < 1) {
        if (result == 0) {
            debug_limit(DBG_NOTICE, "radsrv: rewrite %s results in invalid attribute(s) from %s (%s) to %s", from->conf->rewriteout->confname, from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)), to->conf->name);
            respondprotoerror(rq, RAD_Err_Other_Proxy_Processing_Error);
            goto exit;
        } else {
            debug(DBG_WARN, "radsrv: rewrite malloc failed, ignoring request");
            goto rmclrqexit;
        }
    }

    if (msg->code == RAD_Access_Request || msg->code == RAD_Accounting_Request) {
        learn_nas_identity(from, msg);
        learn_reverse_coa_identifiers(from, msg);
    }
    if (from->conf->add_operator_nas_id && (msg->code == RAD_Access_Request || msg->code == RAD_Accounting_Request) &&
        !add_operator_nas_identifier(from, msg)) {
        debug(DBG_WARN, "radsrv: adding Operator-NAS-Identifier failed, ignoring request");
        goto rmclrqexit;
    }

    if ((msg->code == RAD_Access_Request || IS_COA_REQUEST(msg->code)) &&
        !ensuremsgauthfront(msg))
        goto rmclrqexit;

    if (ttlres == -1 && (options.addttl || to->conf->addttl))
        addttlattr(msg, options.ttlattrtype, to->conf->addttl ? to->conf->addttl : options.addttl);

    free(userascii);
    rq->to = to;
    if ((result = sendrq(rq)) < 1) {
        debug_limit(DBG_NOTICE, "radsrv: failed to send packet to server from %s (%s) to %s", from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)), to->conf->name);
        if (result == 0)
            respondprotoerror(rq, RAD_Err_Other_Proxy_Processing_Error);
    }
    pthread_mutex_unlock(&realm->mutex);
    freerealm(realm);
    return 1;

rmclrqexit:
    rmclientrq(rq, msg->id);
exit:
    freerq(rq);
    free(userascii);
    if (realm) {
        pthread_mutex_unlock(&realm->mutex);
        freerealm(realm);
    }
    return 1;
}

/**
 * @brief check if a server has unanswered requests in the queue
 * 
 * @param server 
 * @return int 0 if no outstanding requests, 1 otherwise
 */
int hasoutstandingrquest(struct server *server) {
    pthread_mutex_lock(&server->newrq_mutex);
    for (int i = 0; i < MAX_REQUESTS; i++) {
        pthread_mutex_lock(server->requests[i].lock);
        if (server->requests[i].rq && server->requests[i].rq->buf[0] != RAD_Status_Server) {
            debug(DBG_DBG, "hasoutstandingrquest: server %s has outstanding requests, continue waiting", server->conf->name);
            pthread_mutex_unlock(server->requests[i].lock);
            pthread_mutex_unlock(&server->newrq_mutex);
            return 1;
        }
        pthread_mutex_unlock(server->requests[i].lock);
    }
    pthread_mutex_unlock(&server->newrq_mutex);
    return 0;
}

/** Called from client readers when waiting for packets times out
 * return 0 if client should continue waiting
 *        1 if client should close the connection and exit
*/
int timeouth(struct server *server) {
    uint8_t unresponsive = 0;
    struct timeval now;

    pthread_mutex_lock(&server->lock);
    unresponsive = server->lostrqs;
    pthread_mutex_unlock(&server->lock);

    if (unresponsive) {
        debug(DBG_WARN, "timeouth: server %s did not respond, closing connection.", server->conf->name);

        if (server->conf->idletimeout > 0)
            if (!hasoutstandingrquest(server))
                return 1;
        if (server->conf->pdef->connecter)
            server->conf->pdef->connecter(server, server->conf->idletimeout ? 5 : 0, 1);
        return 0;
    } else if (server->conf->idletimeout > 0) {
        gettimeofday(&now, NULL);

        if (hasoutstandingrquest(server))
            return 0;

        if (now.tv_sec - server->lastreply.tv_sec > server->conf->idletimeout) {
            debug(DBG_INFO, "timeouth: idle timeout for server %s %s after %ds",
                  server->conf->name, server->dynamiclookuparg ? server->dynamiclookuparg : "",
                  server->conf->idletimeout);
            return 1;
        }
        debug(DBG_DBG, "timeouth: server %s, continue waiting for %ds", server->conf->name, server->conf->idletimeout - (now.tv_sec - server->lastreply.tv_sec));
    }

    return 0;
}

/** Called from client readers if connection is lost 
 * return 0 if client should retry receiving packets
 *        1 if client should clean up and exit
*/
int closeh(struct server *server) {
    debug(DBG_WARN, "closeh: connection to server %s lost", server->conf->name);

    invalidate_reverse_coa_rqs_for_server(server, clconfs);
    drain_coa_dedup(server);

    if (!server->dynamiclookuparg && server->conf->pdef->connecter) {
        server->conf->pdef->connecter(server, 0, 1);
        return 0;
    }
    return 1;
}

/* Called from client readers, handling replies from servers. */
/* returns 0 if packet decode fails, -1 if authentication fails else 1 */
int replyh(struct server *server, uint8_t *buf, int len) {
    struct client *from;
    struct rqout *rqout;
    int ttlres, result = 0;
    struct radmsg *msg = NULL;
    struct tlv *attr;
    char tmp[INET6_ADDRSTRLEN];

    pthread_mutex_lock(&server->lock);
    server->lostrqs = 0;
    pthread_mutex_unlock(&server->lock);

    rqout = server->requests + buf[1];
    pthread_mutex_lock(rqout->lock);
    msg = buf2radmsg(buf, len, server->conf->secret, server->conf->secret_len, rqout->rq ? rqout->rq->msg->auth : NULL);
    if (!msg) {
        debug_limit(DBG_NOTICE, "replyh: message decode error (code %d, id %d ?) from server %s", buf[0], buf[1], server->conf->name);
        memset(buf, 0, len);
        free(buf);
        pthread_mutex_unlock(rqout->lock);
        return 0;
    }
    memset(buf, 0, len);
    free(buf);
    buf = NULL;

    if (msg->code != RAD_Access_Accept && msg->code != RAD_Access_Reject && msg->code != RAD_Access_Challenge &&
        msg->code != RAD_Accounting_Response && msg->code != RAD_Protocol_Error && !IS_COA_RESPONSE(msg->code)) {
        debug_limit(DBG_INFO, "replyh: discarding message type %s (code %d), accepting only access accept, access reject, access challenge, accounting response, protocol error and coa/disconnect ack/nak messages", radmsgtype2string(msg->code), msg->code);
        goto errunlock;
    }

    if (!rqout->tries || !rqout->rq) {
        debug_limit(DBG_INFO, "replyh: no outstanding request with this id (%d) from server %s, ignoring reply", msg->id, server->conf->name);
        goto errunlock;
    }

    switch (msg->authstate) {
    case RSP_RADMSG_INVALID:
    case RSP_RADMSG_MSGAUTH_INVALID:

        debug_limit(DBG_WARN, "replyh: invalid %s in %s (id %d) from server %s",
                    RSP_RADMSG_MSGAUTH_INVALID ? "message-authenticator" : "response-authenticator",
                    radmsgtype2string(msg->code), msg->id, server->conf->name);
        radmsg_free(msg);
        pthread_mutex_unlock(rqout->lock);
        return -1;
    case RSP_RADMSG_VALID:
    case RSP_RADMSG_MSGAUTH_VALID:
        break;
    case RSP_RADMSG_AUTH_UNKNOWN:
    default:
        debug_limit(DBG_ERR, "radsrv: unknown/unhandled authenticator state, this is likely a bug!");
        goto errunlock;
    }

    if (IS_COA_REQUEST(rqout->rq->msg->code)) {
        uint8_t reqcode = rqout->rq->msg->code;
        if ((reqcode == RAD_Disconnect_Request && msg->code != RAD_Disconnect_ACK && msg->code != RAD_Disconnect_NAK) ||
            (reqcode == RAD_CoA_Request && msg->code != RAD_CoA_ACK && msg->code != RAD_CoA_NAK)) {
            debug(DBG_INFO, "replyh: %s (id %d) from %s does not match outstanding request code %d, ignoring",
                  radmsgtype2string(msg->code), msg->id, server->conf->name, reqcode);
            goto errunlock;
        }
    } else if (IS_COA_RESPONSE(msg->code)) {
        debug(DBG_INFO, "replyh: unexpected %s (id %d) from %s for outstanding request code %d, ignoring",
              radmsgtype2string(msg->code), msg->id, server->conf->name, rqout->rq->msg->code);
        goto errunlock;
    }

    debug(DBG_DBG, "got %s message with id %d", radmsgtype2string(msg->code), msg->id);

    if (msg->code == RAD_CoA_NAK || msg->code == RAD_Disconnect_NAK) {
        struct tlv *errorcause = radmsg_gettype(msg, RAD_Attr_Error_Cause);
        if (errorcause && errorcause->l == 4)
            debug(DBG_INFO, "replyh: %s (id %d) from %s with Error-Cause %u",
                  radmsgtype2string(msg->code), msg->id, server->conf->name, tlv2longint(errorcause));
    }

    gettimeofday(&server->lastrcv, NULL);

    if (rqout->rq->msg->code == RAD_Status_Server) {
        freerqoutdata(rqout);
        debug(DBG_NOTICE, "replyh: got status server response from %s", server->conf->name);
        if (server->conf->statusserver == RSP_STATSRV_AUTO)
            server->conf->statusserver = RSP_STATSRV_MINIMAL;
        goto errunlock;
    }

    if (server->conf->reqmsgauth && (server->conf->type == RAD_UDP || server->conf->type == RAD_TCP) &&
        rqout->rq->msg->code == RAD_Access_Request) {
        if (msg->authstate != RSP_RADMSG_MSGAUTH_VALID) {
            debug_limit(DBG_NOTICE, "replyh: discarding %s (id %d) from %s, missing message-authenticator", radmsgtype2string(msg->code), msg->id, server->conf->name);
            goto errunlock;
        }
    }

    from = rqout->rq->from;

    if (msg->code == RAD_Protocol_Error) {
        uint32_t code = 0, cause = 0;
        attr = radmsg_getexttype(msg, RAD_ExtAttr_Original_Packet_Code);
        if (!attr || attr->l != 5) {
            debug(DBG_WARN, "replyh: got Protocol-Error (id %d) from %s with invalid or missing Original-Packet-Code attribute", msg->id, server->conf->name);
            goto errunlock;
        }
        memcpy(&code, attr->v + 1, sizeof(uint32_t));
        code = ntohl(code);
        if (code != rqout->rq->msg->code) {
            debug(DBG_NOTICE, "replyh: Protocol-Error (id %d) from %s Original-Packet-Code %d does not match request, ignoring", msg->id, server->conf->name, code);
            goto errunlock;
        }
        attr = radmsg_gettype(msg, RAD_Attr_Error_Cause);
        if (!attr || attr->l != 4) {
            debug(DBG_NOTICE, "replyh: got Protocol-Error (id %d) from %s with invalid or missing Error-Cause attribute", msg->id, server->conf->name);
            respondprotoerror(rqout->rq, RAD_Err_Other_Proxy_Processing_Error);
            freerqoutdata(rqout);
            goto errunlock;
        }
        cause = tlv2longint(attr);
        if (cause == RAD_Err_Request_Not_Routable || cause == RAD_Err_Other_Proxy_Processing_Error) {
            debug(DBG_INFO, "replyh: Protocol-Error (id %d) from %s indicating proxy network error, forwarding to client", msg->id, server->conf->name);
            /* recirculation not yet implemented, just forward if enabled */
            if (!rqout->rq->from->conf->protocolerror) {
                freerqoutdata(rqout);
                goto errunlock;
            }
        } else if (cause == RAD_Err_Unsupported_Extension) {
            debug_limit(DBG_NOTICE, "replyh: Server %s does not support %s", server->conf->name, radmsgtype2string(code));
            /* recirculation not yet implemented, convert to not routable*/
            respondprotoerror(rqout->rq, RAD_Err_Request_Not_Routable);
            freerqoutdata(rqout);
            goto errunlock;
        }

        replylog(msg, server, rqout->rq);
        goto forwardreply;
    }

    gettimeofday(&server->lastreply, NULL);

    if (server->conf->rewritein && (result = dorewrite(msg, server->conf->rewritein)) < 1) {
        debug(DBG_INFO, "replyh: rewritein failed");
        if (result == 0) {
            debug_limit(DBG_NOTICE, "replyh: rewrite %s results in invalid attribute(s) from %s", server->conf->rewritein->confname, server->conf->name);
            respondprotoerror(rqout->rq, RAD_Err_Other_Proxy_Processing_Error);
            freerqoutdata(rqout);
        } else
            debug(DBG_WARN, "replyh: rewrite malloc failed, ignoring response");
        goto errunlock;
    }

    ttlres = checkttl(msg, options.ttlattrtype);
    if (!ttlres) {
        debug_limit(DBG_INFO, "replyh: ignoring reply from server %s, ttl exceeded", server->conf->name);
        goto errunlock;
    }

    from = rqout->rq->from;

    if ((result = recryptattrs(msg->attrs, server->conf->secret, server->conf->secret_len, from->conf->secret, from->conf->secret_len,
                               rqout->rq->msg->auth, rqout->rq->rqauth)) < 1) {
        if (result == 0) {
            debug_limit(DBG_NOTICE, "replyh: reencrypting passwords failed, invalid attribute(s) from %s", server->conf->rewritein->confname, server->conf->name);
            respondprotoerror(rqout->rq, RAD_Err_Other_Proxy_Processing_Error);
            freerqoutdata(rqout);
        } else {
            debug(DBG_WARN, "replyh: reencrypting passwords failed, ignoring reply");
            goto errunlock;
        }
    }

    replylog(msg, server, rqout->rq);

    if (msg->code == RAD_Access_Accept || msg->code == RAD_Access_Reject)
        if (options.fticks_reporting && from->conf->fticks_viscountry != NULL)
            fticks_log(&options, from, msg, rqout->rq);

    if (rqout->rq->origusername && (attr = radmsg_gettype(msg, RAD_Attr_User_Name))) {
        if (resizeattr(attr, strlen(rqout->rq->origusername)) < 1) {
            debug(DBG_WARN, "replyh: malloc failed, ignoring reply");
            goto errunlock;
        }
        memcpy(attr->v, rqout->rq->origusername, strlen(rqout->rq->origusername));
    }

    if (from->conf->rewriteout && (result = dorewrite(msg, from->conf->rewriteout)) < 1) {
        debug(DBG_WARN, "replyh: rewriteout failed");
        if (result == 0) {
            debug_limit(DBG_NOTICE, "replyh: rewrite %s results in invalid attribute(s) from %s", server->conf->rewritein->confname, server->conf->name);
            respondprotoerror(rqout->rq, RAD_Err_Other_Proxy_Processing_Error);
            freerqoutdata(rqout);
        } else
            debug(DBG_WARN, "replyh: rewrite malloc failed, ignoring response");
        goto errunlock;
    }

    if ((msg->code == RAD_Access_Challenge || msg->code == RAD_Access_Accept || msg->code == RAD_Access_Reject || IS_COA_RESPONSE(msg->code)) &&
        !ensuremsgauthfront(msg))
        goto errunlock;

    if (ttlres == -1 && (options.addttl || from->conf->addttl))
        addttlattr(msg, options.ttlattrtype, from->conf->addttl ? from->conf->addttl : options.addttl);

    debug(DBG_DBG, "replyh: passing %s (id %d) to client %s (%s)", radmsgtype2string(msg->code), rqout->rq->rqid, from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));

forwardreply:
    msg->id = rqout->rq->rqid;
    memcpy(msg->auth, rqout->rq->rqauth, 16);

    radmsg_free(rqout->rq->msg);
    rqout->rq->msg = msg;
    if ((result = sendreply(newrqref(rqout->rq))) < 1) {
        debug_limit(DBG_NOTICE, "replyh: failed to send %s (id %s) to client %s (%s)", radmsgtype2string(msg->code), rqout->rq->rqid, from->conf->name, addr2string(from->addr, tmp, sizeof(tmp)));
        if (result == 0)
            respondprotoerror(rqout->rq, RAD_Err_Other_Proxy_Processing_Error);
    }
    freerqoutdata(rqout);
    pthread_mutex_unlock(rqout->lock);
    return 1;

errunlock:
    radmsg_free(msg);
    pthread_mutex_unlock(rqout->lock);
    return 1;
}

struct request *createstatsrvrq(void) {
    struct request *rq;
    struct tlv *attr;

    rq = newrequest();
    if (!rq)
        return NULL;
    rq->msg = radmsg_init(RAD_Status_Server, 0, NULL);
    if (!rq->msg)
        goto exit;
    attr = maketlv(RAD_Attr_Message_Authenticator, 16, NULL);
    if (!attr)
        goto exit;
    if (!radmsg_add(rq->msg, attr, 1)) {
        freetlv(attr);
        goto exit;
    }
    return rq;

exit:
    freerq(rq);
    return NULL;
}

static void incrementlostrqs(struct server *server) {
    pthread_mutex_lock(&server->lock);
    if (server->lostrqs < MAX_LOSTRQS)
        server->lostrqs++;
    pthread_mutex_unlock(&server->lock);
}

/* code for removing state not finished */
void *clientwr(void *arg) {
    struct server *server = (struct server *)arg;
    struct rqout *rqout = NULL;
    pthread_t clientrdth;
    int i;
    time_t secs;
    uint8_t rnd, do_resend = 0, statusserver_requested = 0;
    struct timeval now, laststatsrv;
    struct timespec timeout;
    struct request *statsrvrq;
    struct clsrvconf *conf;

    assert(server);
    conf = server->conf;

#define ZZZ 900

    if (server->state != RSP_SERVER_STATE_BLOCKING_STARTUP)
        server->state = RSP_SERVER_STATE_STARTUP;
    if (!conf->hostports && server->dynamiclookuparg && !dynamicconfig(server)) {
        server->state = RSP_SERVER_STATE_FAILING;
        debug(DBG_WARN, "%s: dynamicconfig(%s: %s) failed, Not trying again for %ds",
              __func__, server->conf->name, server->dynamiclookuparg, ZZZ);
        goto errexitwait;
    }
    /* FIXME: Is resolving not always done by compileserverconfig(),
     * either as part of static configuration setup or by
     * dynamicconfig() above?  */
    if (!resolvehostports(conf->hostports, conf->hostaf, conf->pdef->socktype)) {
        debug(DBG_WARN, "%s: resolve failed, Not trying again for %ds", __func__, ZZZ);
        server->state = RSP_SERVER_STATE_FAILING;
        goto errexitwait;
    }

    memset(&timeout, 0, sizeof(struct timespec));

    gettimeofday(&server->lastreply, NULL);
    server->lastrcv = server->lastreply;
    laststatsrv = server->lastreply;

    if (conf->pdef->connecter) {
        if (!conf->pdef->connecter(server, server->dynamiclookuparg ? 5 : 0, 0)) {
            server->state = RSP_SERVER_STATE_FAILING;
            if (server->dynamiclookuparg) {
                debug(DBG_WARN, "%s: connect failed, giving up. Not trying again for %ds", __func__, ZZZ);
                goto errexitwait;
            }
            goto errexit;
        }
        if (pthread_create(&clientrdth, &pthread_attr, conf->pdef->clientconnreader, (void *)server)) {
            debugerrno(errno, DBG_ERR, "clientwr: pthread_create failed");
            server->state = RSP_SERVER_STATE_FAILING;
            goto errexit;
        }
    }
    server->state = RSP_SERVER_STATE_CONNECTED;

    for (;;) {
        pthread_mutex_lock(&server->newrq_mutex);
        if (!server->newrq) {
            gettimeofday(&now, NULL);
            /* random 0-7 seconds */
            if (RAND_bytes(&rnd, sizeof(rnd)) != 1)
                rnd = 0;
            rnd /= 32;
            if (conf->statusserver != RSP_STATSRV_OFF) {
                secs = server->lastrcv.tv_sec > laststatsrv.tv_sec ? server->lastrcv.tv_sec : laststatsrv.tv_sec;
                if (now.tv_sec - secs > STATUS_SERVER_PERIOD)
                    secs = now.tv_sec;
                if (!timeout.tv_sec || timeout.tv_sec > secs + STATUS_SERVER_PERIOD + rnd)
                    timeout.tv_sec = secs + STATUS_SERVER_PERIOD + rnd;
            } else {
                if (!timeout.tv_sec || timeout.tv_sec > now.tv_sec + STATUS_SERVER_PERIOD + rnd)
                    timeout.tv_sec = now.tv_sec + STATUS_SERVER_PERIOD + rnd;
            }
#if 0
	    if (timeout.tv_sec > now.tv_sec)
		debug(DBG_DBG, "clientwr: waiting up to %ld secs for new request", timeout.tv_sec - now.tv_sec);
#endif
            pthread_cond_timedwait(&server->newrq_cond, &server->newrq_mutex, &timeout);
            timeout.tv_sec = 0;
        }
        if (server->newrq) {
            debug(DBG_DBG, "clientwr: got new request");
            server->newrq = 0;
        }
        if (server->conreset) {
            debug(DBG_DBG, "clientwr: connection reset; resending all outstanding requests");
            do_resend = 1;
            server->conreset = 0;
            gettimeofday(&server->lastrcv, NULL);
        }
#if 0
	else
	    debug(DBG_DBG, "clientwr: request timer expired, processing request queue");
#endif
        pthread_mutex_unlock(&server->newrq_mutex);

        if (do_resend || server->lastrcv.tv_sec > laststatsrv.tv_sec)
            statusserver_requested = 0;

        for (i = 0; i < MAX_REQUESTS; i++) {
            if (server->clientrdgone) {
                server->state = RSP_SERVER_STATE_FAILING;
                if (conf->pdef->connecter)
                    pthread_join(clientrdth, NULL);
                goto errexit;
            }

            for (; i < MAX_REQUESTS; i++) {
                rqout = server->requests + i;
                if (rqout->rq) {
                    pthread_mutex_lock(rqout->lock);
                    if (rqout->rq)
                        break;
                    pthread_mutex_unlock(rqout->lock);
                }
            }

            if (i == MAX_REQUESTS)
                break;

            gettimeofday(&now, NULL);
            if (do_resend) {
                if (rqout->tries > 0)
                    rqout->tries--;
            } else if (now.tv_sec < rqout->expiry.tv_sec) {
                if (!timeout.tv_sec || rqout->expiry.tv_sec < timeout.tv_sec)
                    timeout.tv_sec = rqout->expiry.tv_sec;
                pthread_mutex_unlock(rqout->lock);
                continue;
            }

            if (rqout->tries > 0 && now.tv_sec - server->lastrcv.tv_sec > conf->retryinterval && !do_resend)
                statusserver_requested = 1;
            if (do_resend && *rqout->rq->buf == RAD_Status_Server) {
                freerqoutdata(rqout);
                pthread_mutex_unlock(rqout->lock);
                continue;
            }
            if (rqout->tries == (*rqout->rq->buf == RAD_Status_Server ? 1 : conf->retrycount + 1)) {
                debug(DBG_DBG, "clientwr: removing expired packet from queue");
                replylog(rqout->rq->msg, server, rqout->rq);
                if (conf->statusserver == RSP_STATSRV_ON || conf->statusserver == RSP_STATSRV_MINIMAL) {
                    if (*rqout->rq->buf == RAD_Status_Server) {
                        debug(DBG_WARN, "clientwr: no status server response, %s dead?", conf->name);
                        incrementlostrqs(server);
                    }
                } else {
                    if (conf->statusserver == RSP_STATSRV_AUTO && *rqout->rq->buf == RAD_Status_Server) {
                        if (server->lastreply.tv_sec >= laststatsrv.tv_sec) {
                            debug(DBG_DBG, "clientwr: status server autodetect failed, disabling status server for %s", conf->name);
                            conf->statusserver = RSP_STATSRV_OFF;
                        }
                    } else {
                        if (now.tv_sec - server->lastrcv.tv_sec >= conf->retryinterval * conf->retrycount)
                            debug(DBG_WARN, "clientwr: no server response, %s dead?", conf->name);
                        incrementlostrqs(server);
                    }
                }
                if (rqout->rq->from) {
                    respondprotoerror(rqout->rq, RAD_Err_Request_Not_Routable);
                }
                freerqoutdata(rqout);
                pthread_mutex_unlock(rqout->lock);
                continue;
            }

            rqout->expiry.tv_sec = now.tv_sec + conf->retryinterval;
            if (!timeout.tv_sec || rqout->expiry.tv_sec < timeout.tv_sec)
                timeout.tv_sec = rqout->expiry.tv_sec;
            rqout->tries++;
            if (!conf->pdef->clientradput(server, rqout->rq->buf, rqout->rq->buflen)) {
                debug(DBG_WARN, "clientwr: could not send request to server %s", conf->name);
                incrementlostrqs(server);
            }
            pthread_mutex_unlock(rqout->lock);
        }
        do_resend = 0;
        if (server->state == RSP_SERVER_STATE_CONNECTED && !(conf->statusserver == RSP_STATSRV_OFF)) {
            gettimeofday(&now, NULL);
            if ((conf->statusserver == RSP_STATSRV_ON && now.tv_sec - (server->lastrcv.tv_sec > laststatsrv.tv_sec ? server->lastrcv.tv_sec : laststatsrv.tv_sec) > STATUS_SERVER_PERIOD) ||
                ((conf->statusserver == RSP_STATSRV_MINIMAL || conf->statusserver == RSP_STATSRV_ON) && statusserver_requested && now.tv_sec - laststatsrv.tv_sec > STATUS_SERVER_PERIOD) ||
                (conf->statusserver == RSP_STATSRV_AUTO && server->lastreply.tv_sec >= laststatsrv.tv_sec)) {

                laststatsrv = now;
                statsrvrq = createstatsrvrq();
                if (statsrvrq) {
                    statsrvrq->to = server;
                    debug(DBG_DBG, "clientwr: sending %s to %s", radmsgtype2string(RAD_Status_Server), conf->name);
                    if (sendrq(statsrvrq) < 1)
                        debug(DBG_ERR, "clientwr: failed to send status-server request, this is likely a bug!");
                }
                statusserver_requested = 0;
            }
        }
    }

errexitwait:
    /* flush request queue so we don't block incoming retries by removing blocked duplicates*/
    for (i = 0; i < MAX_REQUESTS; i++) {
        rqout = server->requests + i;
        pthread_mutex_lock(rqout->lock);
        if (rqout->rq) {
            if (rqout->rq->from && (rqout->rq->from->conf->type == RAD_TCP || rqout->rq->from->conf->type == RAD_TLS)) {
                respondprotoerror(rqout->rq, RAD_Err_Request_Not_Routable);
            } else {
                rmclientrq(rqout->rq, rqout->rq->rqid);
            }
        }
        freerqoutdata(rqout);
        pthread_mutex_unlock(rqout->lock);
    }
    sleep(ZZZ);
errexit:
    debug(DBG_DBG, "clientwr: server %s (%s) finished, cleaning up", server->conf->name,
          server->dynamiclookuparg ? server->dynamiclookuparg : "static");
    invalidate_reverse_coa_rqs_for_server(server, clconfs);
    if (server->dynamiclookuparg) {
        removeserversubrealms(realms, conf);
        freeclsrvconf(conf);
    } else {
        pthread_mutex_lock(server->conf->lock);
        server->conf->servers = NULL;
        pthread_mutex_unlock(server->conf->lock);
    }
    for (i = 0; i < MAX_REQUESTS; i++) {
        pthread_mutex_lock(server->requests[i].lock);
        if (server->requests[i].rq && server->requests[i].rq->from)
            respondprotoerror(server->requests[i].rq, RAD_Err_Request_Not_Routable);
        pthread_mutex_unlock(server->requests[i].lock);
    }
    freeserver(server, 1);
    return NULL;
}

void createlistener(uint8_t type, char *arg) {
    pthread_t th;
    struct addrinfo *res;
    int s = -1, on = 1, *sp = NULL;
    struct hostportres *hp = newhostport(arg, protodefs[type]->portdefault, 0);
    char tmp[INET6_ADDRSTRLEN];

    if (!hp || !resolvehostport(hp, AF_UNSPEC, protodefs[type]->socktype, 1))
        debugx(1, DBG_ERR, "createlistener: failed to resolve %s", arg);

    for (res = hp->addrinfo; res; res = res->ai_next) {
        s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (s < 0) {
            debugerrno(errno, DBG_WARN, "createlistener: socket failed");
            continue;
        }
        if (setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) == -1)
            debugerrno(errno, DBG_WARN, "createlistener: SO_REUSEADDR");

        disable_DF_bit(s, res);

#ifdef IPV6_V6ONLY
        if (res->ai_family == AF_INET6)
            if (setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on)) == -1)
                debugerrno(errno, DBG_WARN, "createlistener: IPV6_V6ONLY");
#endif
        if (res->ai_socktype == SOCK_DGRAM) {
            if (res->ai_family == AF_INET6) {
                if (setsockopt(s, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on)) == -1)
                    debugerrno(errno, DBG_WARN, "craetelistener: IPV6_RECVPKTINFO");
            } else if (res->ai_family == AF_INET) {
#if defined(IP_PKTINFO)
                if (setsockopt(s, IPPROTO_IP, IP_PKTINFO, &on, sizeof(on)) == -1)
                    debugerrno(errno, DBG_WARN, "createlistener: IP_PKTINFO");
#elif defined(IP_RECVDSTADDR)
                if (setsockopt(s, IPPROTO_IP, IP_RECVDSTADDR, &on, sizeof(on)) == -1)
                    debugerrno(errno, DBG_WARN, "createlistener: IP_RECVDSTADDR");
#endif
            }
        }
        if (bind(s, res->ai_addr, res->ai_addrlen)) {
            debugerrno(errno, DBG_WARN, "createlistener: bind to address %s failed", addr2string(res->ai_addr, tmp, sizeof(tmp)));
            close(s);
            continue;
        }

        sp = malloc(sizeof(int));
        if (!sp)
            debugx(1, DBG_ERR, "malloc failed");
        *sp = s;
        if (pthread_create(&th, &pthread_attr, protodefs[type]->listener, (void *)sp))
            debugerrnox(errno, DBG_ERR, "pthread_create failed");
        pthread_detach(th);
    }
    if (!sp)
        debugx(1, DBG_ERR, "createlistener: socket/bind failed");

    debug(DBG_WARN, "createlistener: listening for %s on %s:%s", protodefs[type]->name, hp->host ? hp->host : "*", hp->port);
    freehostport(hp);
}

/* once a second: reverse coa requests whose answer is overdue go to the next candidate
   or are answered 502, see reverse_coa_expire_clients() */
static void *reverse_coa_sweeper(void *arg) {
    for (;;) {
        sleep(1);
        reverse_coa_expire_clients(clconfs);
    }
    return NULL;
}

void createlisteners(uint8_t type) {
    int i;
    char **args;

    args = protodefs[type]->getlistenerargs();
    if (args)
        for (i = 0; args[i]; i++)
            createlistener(type, args[i]);
    else
        createlistener(type, NULL);
}

void randinit(void) {
    time_t t;
    pid_t pid;

    while (!RAND_status()) {
        t = time(NULL);
        pid = getpid();
        RAND_seed((unsigned char *)&t, sizeof(time_t));
        RAND_seed((unsigned char *)&pid, sizeof(pid));
    }
}

struct list *addsrvconfs(char *value, char **names) {
    struct list *conflist;
    int n;
    struct list_node *entry;
    struct clsrvconf *conf = NULL;

    if (!names || !*names)
        return NULL;

    conflist = list_create();
    if (!conflist) {
        debug(DBG_ERR, "malloc failed");
        return NULL;
    }

    for (n = 0; names[n]; n++) {
        for (entry = list_first(srvconfs); entry; entry = list_next(entry)) {
            conf = (struct clsrvconf *)entry->data;
            if (!strcasecmp(names[n], conf->name))
                break;
        }
        if (!entry) {
            debug(DBG_ERR, "addsrvconfs failed for realm %s, no server named %s", value, names[n]);
            list_free(conflist);
            return NULL;
        }
        if (!list_push(conflist, conf)) {
            debug(DBG_ERR, "malloc failed");
            list_free(conflist);
            return NULL;
        }
        debug(DBG_DBG, "addsrvconfs: added server %s for realm %s", conf->name, value);
    }
    return conflist;
}

void freerealm(struct realm *realm) {
    if (!realm)
        return;
    debug(DBG_DBG, "freerealm: called with refcount %d", realm->refcount);
    pthread_mutex_lock(&realm->refmutex);
    if (--realm->refcount) {
        pthread_mutex_unlock(&realm->refmutex);
        return;
    }
    pthread_mutex_unlock(&realm->refmutex);

    free(realm->name);
    free(realm->message);
    regfree(&realm->regex);
    pthread_mutex_destroy(&realm->refmutex);
    pthread_mutex_destroy(&realm->mutex);
    /* if refcount == 0, all subrealms gone */
    list_destroy(realm->subrealms);
    /* if refcount == 0, all srvconfs gone */
    list_destroy(realm->srvconfs);
    /* if refcount == 0, all accsrvconfs gone */
    list_destroy(realm->accsrvconfs);
    /* if refcount == 0, all coasrvconfs gone */
    list_destroy(realm->coasrvconfs);
    freerealm(realm->parent);
    free(realm);
}

struct realm *addrealm(struct list *realmlist, char *value, char **servers, char **accservers, char **coaservers, char *message, uint8_t accresp, uint8_t acclog) {
    int n;
    struct realm *realm;
    char *s, *regex = NULL;

    if (*value == '/') {
        /* regexp, remove optional trailing / if present */
        if (value[strlen(value) - 1] == '/')
            value[strlen(value) - 1] = '\0';
    } else {
        /* not a regexp, let us make it one */
        if (*value == '*' && !value[1])
            regex = stringcopy(".*", 0);
        else {
            for (n = 0, s = value; *s;)
                if (*s++ == '.')
                    n++;
            regex = malloc(strlen(value) + n + 3);
            if (regex) {
                regex[0] = '@';
                for (n = 1, s = value; *s; s++) {
                    if (*s == '.')
                        regex[n++] = '\\';
                    regex[n++] = *s;
                }
                regex[n++] = '$';
                regex[n] = '\0';
            }
        }
        if (!regex) {
            debug(DBG_ERR, "malloc failed");
            realm = NULL;
            goto exit;
        }
        debug(DBG_DBG, "addrealm: constructed regexp %s from %s", regex, value);
    }

    realm = malloc(sizeof(struct realm));
    if (!realm) {
        debug(DBG_ERR, "malloc failed");
        goto exit;
    }
    memset(realm, 0, sizeof(struct realm));

    if (pthread_mutex_init(&realm->mutex, NULL) ||
        pthread_mutex_init(&realm->refmutex, NULL)) {
        debugerrno(errno, DBG_ERR, "mutex init failed");
        free(realm);
        realm = NULL;
        goto exit;
    }
    newrealmref(realm);

    realm->name = stringcopy(value, 0);
    if (!realm->name) {
        debug(DBG_ERR, "malloc failed");
        goto errexit;
    }
    if (message && strlen(message) > 253) {
        debug(DBG_ERR, "ReplyMessage can be at most 253 bytes");
        goto errexit;
    }
    realm->message = message;
    realm->accresp = accresp;
    realm->acclog = acclog;

    if (regcomp(&realm->regex, regex ? regex : value + 1, REG_EXTENDED | REG_ICASE | REG_NOSUB)) {
        debug(DBG_ERR, "addrealm: failed to compile regular expression %s", regex ? regex : value + 1);
        goto errexit;
    }

    if (servers && *servers) {
        realm->srvconfs = addsrvconfs(value, servers);
        if (!realm->srvconfs)
            goto errexit;
    }

    if (accservers && *accservers) {
        realm->accsrvconfs = addsrvconfs(value, accservers);
        if (!realm->accsrvconfs)
            goto errexit;
    }

    if (coaservers && *coaservers) {
        struct list_node *coaentry;

        realm->coasrvconfs = addsrvconfs(value, coaservers);
        if (!realm->coasrvconfs)
            goto errexit;

        for (coaentry = list_first(realm->coasrvconfs); coaentry; coaentry = list_next(coaentry))
            if (((struct clsrvconf *)coaentry->data)->dynamiclookupcommand)
                debug(DBG_WARN, "addrealm: coaServer %s for realm %s has DynamicLookupCommand, not supported for coa",
                      ((struct clsrvconf *)coaentry->data)->name, value);
    }

    if (!list_push(realmlist, realm)) {
        debug(DBG_ERR, "malloc failed");
        pthread_mutex_destroy(&realm->mutex);
        goto errexit;
    }

    debug(DBG_DBG, "addrealm: added realm %s", value);
    goto exit;

errexit:
    while (list_shift(realm->srvconfs))
        ;
    while (list_shift(realm->accsrvconfs))
        ;
    while (list_shift(realm->coasrvconfs))
        ;
    freerealm(realm);
    realm = NULL;
exit:
    free(regex);
    if (servers) {
        if (realm)
            for (n = 0; servers[n]; n++)
                newrealmref(realm);
        freegconfmstr(servers);
    }
    if (accservers) {
        if (realm)
            for (n = 0; accservers[n]; n++)
                newrealmref(realm);
        freegconfmstr(accservers);
    }
    if (coaservers) {
        if (realm)
            for (n = 0; coaservers[n]; n++)
                newrealmref(realm);
        freegconfmstr(coaservers);
    }
    return realm;
}

struct list *createsubrealmservers(struct realm *realm, struct list *srvconfs) {
    struct list_node *entry;
    struct clsrvconf *conf, *srvconf;
    struct list *subrealmservers = NULL;

    if (list_first(srvconfs)) {
        subrealmservers = list_create();
        if (!subrealmservers)
            return NULL;
    }

    for (entry = list_first(srvconfs); entry; entry = list_next(entry)) {
        conf = (struct clsrvconf *)entry->data;
        if (!conf->servers && conf->dynamiclookupcommand) {
            debug(DBG_DBG, "%s: copying config %s", __func__, conf->name);
            srvconf = shallowcloneserver(conf);
            if (!srvconf)
                continue;

            if (!addserver(srvconf, realm->name)) {
                freeclsrvconf(srvconf);
                continue;
            }
            conf = srvconf;
        }
        if (conf->servers) {
            if (list_push(subrealmservers, conf))
                newrealmref(realm);
            else
                debug(DBG_ERR, "malloc failed");
        }
    }
    return subrealmservers;
}

struct realm *adddynamicrealmserver(struct realm *realm, char *id) {
    struct realm *newrealm = NULL;
    char *realmname, *s;

    /* create dynamic for the realm (string after last @, exit if nothing after @ */
    realmname = strrchr(id, '@');
    if (!realmname)
        return NULL;
    realmname++;
    if (!*realmname)
        return NULL;
    for (s = realmname; *s; s++)
        if (*s != '.' && *s != '-' && !isalnum((int)*s))
            return NULL;

    if (!realm->subrealms)
        realm->subrealms = list_create();
    if (!realm->subrealms)
        return NULL;

    newrealm = addrealm(realm->subrealms, realmname, NULL, NULL, NULL, stringcopy(realm->message, 0), realm->accresp, realm->acclog);
    if (!newrealm) {
        list_destroy(realm->subrealms);
        realm->subrealms = NULL;
        return NULL;
    }

    newrealm->parent = newrealmref(realm);
    /* add server and accserver to newrealm */
    newrealm->srvconfs = createsubrealmservers(newrealm, realm->srvconfs);
    newrealm->accsrvconfs = createsubrealmservers(newrealm, realm->accsrvconfs);
    return newrealm;
}

int dynamicconfigexternal(struct server *server) {
    int ok = 0, fd[2], status;
    pid_t pid;
    struct clsrvconf *conf = server->conf;
    struct gconffile *cf = NULL;
    struct pollfd fds[1];
    FILE *pipein;

    if (pipe(fd) > 0) {
        debugerrno(errno, DBG_ERR, "dynamicconfigexternal: pipe error");
        return 0;
    }
    pid = fork();
    if (pid < 0) {
        debugerrno(errno, DBG_ERR, "dynamicconfigexternal: fork error");
        close(fd[0]);
        close(fd[1]);
        return 0;
    } else if (pid == 0) {
        /* child */
        close(fd[0]);
        if (fd[1] != STDOUT_FILENO) {
            if (dup2(fd[1], STDOUT_FILENO) != STDOUT_FILENO)
                _exit(127);
            close(fd[1]);
        }
        if (execlp(conf->dynamiclookupcommand, conf->dynamiclookupcommand, server->dynamiclookuparg, NULL) < 0)
            _exit(127);
    }

    close(fd[1]);
    pipein = fdopen(fd[0], "r");
    fds[0].fd = fd[0];
    fds[0].events = POLLIN;
    status = poll(fds, 1, 5000);
    if (status < 0) {
        debugerrno(errno, DBG_ERR, "dynamicconfigexternal: error while waiting for command output");
    } else if (status == 0) {
        debug(DBG_WARN, "dynamicconfigexternal: command did not return anything in time");
        kill(pid, SIGKILL);
    } else {
        pipein = pushgconffile(&cf, pipein, conf->dynamiclookupcommand);
        if (pipein) {
            ok = getgenericconfig(&cf, NULL, "Server", CONF_CBK, confserver_cb, (void *)conf, NULL);
            freegconf(&cf);
            pipein = NULL;
        }
    }
    if (pipein)
        fclose(pipein);

    if (waitpid(pid, &status, 0) < 0) {
        debugerrno(errno, DBG_ERR, "dynamicconfigexternal: wait error");
        return 0;
    }

    if (status) {
        debug(DBG_INFO, "dynamicconfigexternal: command exited with status %d",
              WEXITSTATUS(status));
        return 0;
    }

    return ok;
}

int dynamicconfigsrv(struct server *server, const char *srvstring) {
    struct clsrvconf *conf = server->conf;
    struct srv_record **srv;
    char **hostports;
    char *servername;
    int i, j, srvcount = 0, result = 0;

    debug(DBG_DBG, "dynamicconfigsrv: starting SRV lookup (%s) for %s", conf->dynamiclookupcommand, srvstring);
    srv = querysrv(srvstring, 2);

    if (!srv || !srv[0]) {
        debug(DBG_NOTICE, "dynamicconfigsrv: no SRV record for %s (%s)", server->dynamiclookuparg, srvstring);
        goto exitsrv;
    }

    /* sort srv records by priority, ascending; counting the entries as a sideeffect */
    for (i = 1; srv[i]; i++) {
        struct srv_record *key = srv[i];
        for (j = i - 1; j >= 0 && srv[j]->priority > key->priority; j--)
            srv[j + 1] = srv[j];
        srv[j + 1] = key;
    }
    srvcount = i;

    hostports = calloc(srvcount + 1, sizeof(char *));
    if (!hostports) {
        debug(DBG_ERR, "malloc failed");
        goto exitsrv;
    }

    for (i = 0; srv[i]; i++) {
        char *hostport;
        if (asprintf(&hostport, "%s:%d", srv[i]->host, srv[i]->port) < 0) {
            debug(DBG_ERR, "malloc failed");
            goto exithostport;
        }
        hostports[i] = hostport;
    }

    if (asprintf(&servername, "dynamic:%s", server->dynamiclookuparg) < 0) {
        debug(DBG_ERR, "malloc failed");
        goto exithostport;
    }

    conf->name = servername;
    conf->hostsrc = hostports;

    if (!mergesrvconf(conf, NULL)) {
        goto exitservername;
    }
    result = compileserverconfig(conf, "dynamicconfig");

exitservername:
    free(servername);
exithostport:
    freegconfmstr(hostports);
exitsrv:
    freesrvresponse(srv);
    return result;
}

int dynamicconfignaptr(struct server *server) {
    int i, result = 0;
    struct naptr_record **naptr;
    debug(DBG_DBG, "dynamicconfignaptr: starting NAPTR lookup (%s) for %s", server->conf->dynamiclookupcommand, server->dynamiclookuparg);
    naptr = querynaptr(server->dynamiclookuparg, 2);
    if (!naptr) {
        debug(DBG_NOTICE, "dynamicconfignaptr: no NAPTR record for %s", server->dynamiclookuparg);
        return 0;
    }

    for (i = 0; naptr[i]; i++) {
        if (strcasecmp(strchr(server->conf->dynamiclookupcommand, ':') + 1, naptr[i]->services) == 0) {
            /* currently only the 'S' flag (perform SRV lookup) is supported */
            if (strncasecmp(naptr[i]->flags, "S", sizeof("S")) != 0)
                continue;

            debug(DBG_DBG, "dynamicconfignaptr: found matching NAPTR record: %s", naptr[i]->replacement);
            result = dynamicconfigsrv(server, naptr[i]->replacement);
            break;
        }
    }
    freenaptrresponse(naptr);
    return result;
}

int dynamicconfig(struct server *server) {
    struct clsrvconf *conf = server->conf;
    char *srvquery, *srvext;
    int result = 0;

    debug(DBG_DBG, "dynamicconfig: need dynamic server config for %s", server->dynamiclookuparg);
    if (strncasecmp(conf->dynamiclookupcommand, "naptr:", sizeof("naptr:") - 1) == 0) {
        result = dynamicconfignaptr(server);
    } else if (strncasecmp(conf->dynamiclookupcommand, "srv:", sizeof("srv:") - 1) == 0) {
        srvext = strchr(conf->dynamiclookupcommand, ':');
        if (!srvext)
            return 0;

        if (asprintf(&srvquery, "%s%s%s", srvext + 1, conf->dynamiclookupcommand[strlen(conf->dynamiclookupcommand) - 1] == '.' ? "" : ".", server->dynamiclookuparg) < 0)
            return 0;

        result = dynamicconfigsrv(server, srvquery);
        free(srvquery);
    } else {
        result = dynamicconfigexternal(server);
    }

    if (!result)
        debug(DBG_WARN, "dynamicconfig: failed to obtain dynamic server config for %s", server->dynamiclookuparg);
    else
        debug(DBG_NOTICE, "dynamicconfig: found dynamic server for realm %s", server->dynamiclookuparg);

    return result;
}

int setttlattr(struct options *opts, char *defaultattr) {
    char *ttlattr = opts->ttlattr ? opts->ttlattr : defaultattr;

    if (vattrname2val(ttlattr, opts->ttlattrtype, opts->ttlattrtype + 1) &&
        (opts->ttlattrtype[1] != 256 || opts->ttlattrtype[0] < 256))
        return 1;
    debug(DBG_ERR, "setttlattr: invalid TTLAttribute value %s", ttlattr);
    return 0;
}

void freeclsrvconf(struct clsrvconf *conf) {
    assert(conf);
    debug(DBG_DBG, "%s: freeing %p (%s)", __func__, conf, conf->name ? conf->name : "incomplete");
    if (!conf->shallow) {
#if defined(RADPROT_TLS) || defined(RADPROT_DTLS)
        freegconfmstr(conf->confmatchcertattrs);
        freematchcertattr(conf);
#endif
        reverse_coa_free_realms(conf);
        freegconfmstr(conf->reverse_coa_realms);
        reverse_coa_free_nas_identifier(conf);
        free(conf->nas_identifier);
        free(conf->name);
        if (conf->hostsrc)
            freegconfmstr(conf->hostsrc);
        free(conf->portsrc);
        freegconfmstr(conf->source);
        free(conf->secret);
        free(conf->tls);
        free(conf->pskid);
        free(conf->pskkey);
        free(conf->confrewritein);
        free(conf->confrewriteout);
        free(conf->sniservername);
        free(conf->servername);
        if (conf->rewriteusername) {
            if (conf->rewriteusername->regex)
                regfree(conf->rewriteusername->regex);
            free(conf->rewriteusername->replacement);
            free(conf->rewriteusername);
        }
        free(conf->dynamiclookupcommand);
        conf->rewritein = NULL;
        conf->rewriteout = NULL;
        if (conf->hostports)
            freehostports(conf->hostports);
        if (conf->lock) {
            pthread_mutex_destroy(conf->lock);
            free(conf->lock);
        }
        /* not touching ssl_ctx, clients and servers */
    }
    free(conf);
}

int mergeconfstring(char **dst, char **src) {
    char *t;

    if (src && *src) {
        *dst = *src;
        *src = NULL;
        return 1;
    }
    if (*dst) {
        t = stringcopy(*dst, 0);
        if (!t) {
            debug(DBG_ERR, "malloc failed");
            return 0;
        }
        *dst = t;
    }
    return 1;
}

char **mstringcopy(char **in) {
    char **out;
    int n;

    if (!in)
        return NULL;

    for (n = 0; in[n];)
        n++;
    out = malloc((n + 1) * sizeof(char *));
    if (!out)
        return NULL;
    for (n = 0; in[n]; n++) {
        out[n] = stringcopy(in[n], 0);
        if (!out[n]) {
            freegconfmstr(out);
            return NULL;
        }
    }
    out[n] = NULL;
    return out;
}

int mergeconfmstring(char ***dst, char ***src) {
    char **t;

    if (src && *src) {
        *dst = *src;
        *src = NULL;
        return 1;
    }
    if (*dst) {
        t = mstringcopy(*dst);
        if (!t) {
            debug(DBG_ERR, "malloc failed");
            return 0;
        }
        *dst = t;
    }
    return 1;
}

/**
 * Merge config src into dst.
 * Assumes that dst is a shallow copy. All values defined in src are
 * moved to dst (no memory is duplicated, but pointers in src are set to NULL).
 * All number values from src are copied to dst. 
 * For NULL values in src the shallow data in dst is duplicated, resulting in a deep copy of dst.
 * If src is NULL, simply a deep copy of dst is created.
 * 
 * @param dst the destination for the values
 * @param src the source for the values, or NULL
 * @return 1 if successful, 0 otherwise
 */
int mergesrvconf(struct clsrvconf *dst, struct clsrvconf *src) {
    if (!mergeconfstring(&dst->name, src ? &src->name : NULL) ||
        !mergeconfmstring(&dst->hostsrc, src ? &src->hostsrc : NULL) ||
        !mergeconfstring(&dst->portsrc, src ? &src->portsrc : NULL) ||
        !mergeconfmstring(&dst->source, src ? &src->source : NULL) ||
        !mergeconfstring((char **)&dst->secret, (char **)(src ? &src->secret : NULL)) ||
        !mergeconfstring(&dst->tls, src ? &src->tls : NULL) ||
        !mergeconfstring(&dst->pskid, src ? &src->pskid : NULL) ||
        !mergeconfstring((char **)&dst->pskkey, src ? (char **)&src->pskkey : NULL) ||
        !mergeconfmstring(&dst->confmatchcertattrs, src ? &src->confmatchcertattrs : NULL) ||
        !mergeconfstring(&dst->confrewritein, src ? &src->confrewritein : NULL) ||
        !mergeconfstring(&dst->confrewriteout, src ? &src->confrewriteout : NULL) ||
        !mergeconfstring(&dst->confrewriteusername, src ? &src->confrewriteusername : NULL) ||
        !mergeconfstring(&dst->dynamiclookupcommand, src ? &src->dynamiclookupcommand : NULL) ||
        !mergeconfstring(&dst->fticks_viscountry, src ? &src->fticks_viscountry : NULL) ||
        !mergeconfstring(&dst->fticks_visinst, src ? &src->fticks_visinst : NULL) ||
        !mergeconfstring(&dst->sniservername, src ? &src->sniservername : NULL) ||
        !mergeconfstring(&dst->servername, src ? &src->servername : NULL) ||
        !mergeconfstring(&dst->nas_identifier, src ? &src->nas_identifier : NULL) ||
        !mergeconfmstring(&dst->reverse_coa_realms, src ? &src->reverse_coa_realms : NULL))
        return 0;

    if (src) {
        dst->type = src->type;
        if (src->pdef)
            dst->pdef = src->pdef;
        dst->hostaf = src->hostaf;
        dst->secret_len = src->secret_len;
        dst->pskkeylen = src->pskkeylen;
        dst->certnamecheck = src->certnamecheck;
        dst->certcncheck = src->certcncheck;
        if (src->retryinterval != 255)
            dst->retryinterval = src->retryinterval;
        if (src->retrycount != 255)
            dst->retrycount = src->retrycount;
        dst->addttl = src->addttl;
        dst->keepalive = src->keepalive;
        dst->statusserver = src->statusserver;
        dst->idletimeout = src->idletimeout;
        dst->loopprevention = src->loopprevention;
        dst->blockingstartup = src->blockingstartup;
        dst->sni = src->sni;
        dst->dtlsmtu = src->dtlsmtu;
        dst->reqmsgauth = src->reqmsgauth;
    }
    dst->shallow = 0;
    return 1;
}

/** Set *AF according to IPV4ONLY and IPV6ONLY:
    - If both are set, the function fails.
    - If exactly one is set, *AF is set accordingly.
    - If none is set, *AF is not affected.
    Return 0 on success and !0 on failure.
    In the case of an error, *AF is not affected.  */
int config_hostaf(const char *desc, int ipv4only, int ipv6only, int *af) {
    assert(af != NULL);
    if (ipv4only && ipv6only) {
        debug(DBG_ERR, "error in block %s, at most one of IPv4Only and "
                       "IPv6Only can be enabled",
              desc);
        return -1;
    }
    if (ipv4only)
        *af = AF_INET;
    if (ipv6only)
        *af = AF_INET6;
    return 0;
}

static int confapplytls(struct clsrvconf *conf, const char *block, char *defaulttls) {
#if defined(RADPROT_TLS) || defined(RADPROT_DTLS)
    if (conf->type == RAD_TLS || conf->type == RAD_DTLS) {
        if (conf->tls)
            conf->tlsconf = tlsgettls(conf->tls);
        else {
            if (conf->pskkey)
                conf->tlsconf = tlsgetdefaultpsk();
            else if (!(conf->tlsconf = tlsgettls(defaulttls)))
                conf->tlsconf = tlsgettls("default");
        }
        if (!conf->tlsconf) {
            debug(DBG_ERR, "error in block %s, no tls context defined", block);
            return 0;
        }
        if (!conf->pskkey && !conf->tlsconf->certfile) {
            debug(DBG_ERR, "error in block %s, tls context %s has no certificate", block, conf->tlsconf->name);
            return 0;
        }
        if (conf->confmatchcertattrs) {
            int i;
            for (i = 0; conf->confmatchcertattrs[i]; i++) {
                if (!addmatchcertattr(conf, conf->confmatchcertattrs[i])) {
                    debug(DBG_ERR, "error in block %s, invalid MatchCertificateAttributeValue", block);
                    return 0;
                }
            }
        }
        if (!tlsgetctx(conf->type, conf->tlsconf)) {
            debug(DBG_ERR, "failed to initialize TLS context %s for block %s", conf->tlsconf->name, block);
            return 0;
        }
    }
    return 1;
#else
    debug(DBG_ERR, "cannot apply tls config, radsecproxy was not compiled with TLS/DTLS support");
    return 0;
#endif

    return 1;
}

int confclient_cb(struct gconffile **cf, void *arg, char *block, char *opt, char *val) {
    struct clsrvconf *conf, *existing;
    char *conftype = NULL, *rewriteinalias = NULL, *identifierrouting = NULL;
    long int dupinterval = LONG_MIN, addttl = LONG_MIN, coaport = LONG_MIN;
    uint8_t ipv4only = 0, ipv6only = 0;
    struct list_node *entry;

    debug(DBG_DBG, "confclient_cb called for %s", block);
    conf = calloc(1, sizeof(struct clsrvconf));
    if (!conf)
        debugx(1, DBG_ERR, "malloc failed");
    conf->certnamecheck = 1;
    conf->reqmsgauth = options.reqmsgauth;
    conf->idletimeout = IDLE_TIMEOUT_DEFAULT;
    conf->protocolerror = options.protocolerror;

    if (!getgenericconfig(
            cf, block,
            "type", CONF_STR, &conftype,
            "host", CONF_MSTR, &conf->hostsrc,
            "IPv4Only", CONF_BLN, &ipv4only,
            "IPv6Only", CONF_BLN, &ipv6only,
            "secret", CONF_STR_NOESC, &conf->secret,
#if defined(RADPROT_TLS) || defined(RADPROT_DTLS)
            "tls", CONF_STR, &conf->tls,
            "PSKidentity", CONF_STR, &conf->pskid,
            "PSKkey", CONF_STR_NOESC, &conf->pskkey,
            "MatchCertificateAttribute", CONF_MSTR, &conf->confmatchcertattrs,
            "CertificateNameCheck", CONF_BLN, &conf->certnamecheck,
            "CertificateCNCheck", CONF_BLN, &conf->certcncheck,
            "ServerName", CONF_STR, &conf->servername,
#endif
            "ReverseCoAOperatorRealm", CONF_MSTR, &conf->reverse_coa_realms,
            "ReverseCoAIdentifierRouting", CONF_STR, &identifierrouting,
            "ReverseCoAMaxIdentifiers", CONF_LINT, &conf->reverse_coa_max_identifiers,
            "NASidentifier", CONF_STR, &conf->nas_identifier,
            "reverseCoATimeout", CONF_LINT, &conf->reverse_coa_timeout,
            "CoAPort", CONF_LINT, &coaport,
            "DuplicateInterval", CONF_LINT, &dupinterval,
            "idleTimeout", CONF_LINT, &conf->idletimeout,
            "addTTL", CONF_LINT, &addttl,
            "tcpKeepalive", CONF_BLN, &conf->keepalive,
            "rewrite", CONF_STR, &rewriteinalias,
            "rewriteIn", CONF_STR, &conf->confrewritein,
            "rewriteOut", CONF_STR, &conf->confrewriteout,
            "rewriteattribute", CONF_STR, &conf->confrewriteusername,
            "fticksVISCOUNTRY", CONF_STR, &conf->fticks_viscountry,
            "fticksVISINST", CONF_STR, &conf->fticks_visinst,
            "requireMessageAuthenticator", CONF_BLN, &conf->reqmsgauth,
            "requireMessageAuthenticatorProxy", CONF_BLN, &conf->reqmsgauthproxy,
            "ProtocolError", CONF_BLN, &conf->protocolerror,
            "acceptCoA", CONF_BLN, &conf->accept_coa,
            "addOperatorNASIdentifier", CONF_BLN, &conf->add_operator_nas_id,
            "reverseCoAFallback", CONF_BLN, &conf->reverse_coa_fallback,
            "reverseCoASibling", CONF_BLN, &conf->reverse_coa_sibling,
            NULL))
        debugx(1, DBG_ERR, "configuration error");

    conf->name = stringcopy(val, 0);
    if (conf->name && !conf->hostsrc) {
        conf->hostsrc = malloc(2 * sizeof(char *));
        if (conf->hostsrc) {
            conf->hostsrc[0] = stringcopy(val, 0);
            conf->hostsrc[1] = NULL;
        }
    }
    if (!conf->name || !conf->hostsrc || !conf->hostsrc[0])
        debugx(1, DBG_ERR, "malloc failed");

    if (!conftype)
        debugx(1, DBG_ERR, "error in block %s, option type missing", block);
    conf->type = protoname2int(conftype);
    if (conf->type == 255)
        debugx(1, DBG_ERR, "error in block %s, unknown transport %s", block, conftype);
    free(conftype);
    conf->pdef = protodefs[conf->type];

    if (!confapplytls(conf, block, "defaultClient"))
        debugx(1, DBG_ERR, "config error: ^");

    conf->hostaf = AF_UNSPEC;
    if (config_hostaf("top level", options.ipv4only, options.ipv6only, &conf->hostaf))
        debugx(1, DBG_ERR, "config error: ^");
    if (config_hostaf(block, ipv4only, ipv6only, &conf->hostaf))
        debugx(1, DBG_ERR, "error in block %s: ^", block);

    if (dupinterval != LONG_MIN) {
        if (dupinterval < 0 || dupinterval > 255)
            debugx(1, DBG_ERR, "error in block %s, value of option DuplicateInterval is %d, must be 0-255", block, dupinterval);
        conf->dupinterval = (uint8_t)dupinterval;
    } else
        conf->dupinterval = conf->pdef->duplicateintervaldefault;

    if (addttl != LONG_MIN) {
        if (addttl < 0 || addttl > 255)
            debugx(1, DBG_ERR, "error in block %s, value of option addTTL is %d, must be 0-255", block, addttl);
        conf->addttl = (uint8_t)addttl;
    }

    if (!reverse_coa_compile_realms(conf))
        debugx(1, DBG_ERR, "error in block %s, invalid ReverseCoAOperatorRealm", block);
    if (!reverse_coa_compile_nas_identifier(conf))
        debugx(1, DBG_ERR, "error in block %s, invalid NASidentifier regexp", block);
    if (conf->reverse_coa_sibling && conf->type != RAD_TLS && conf->type != RAD_DTLS)
        debugx(1, DBG_ERR, "error in block %s, reverseCoASibling only supported for tls and dtls", block);
    if (conf->reverse_coa_sibling && (conf->nas_identifier || conf->reverse_coa_realms))
        debugx(1, DBG_ERR, "error in block %s, reverseCoASibling cannot be combined with NASidentifier or ReverseCoAOperatorRealm", block);

    if (identifierrouting) {
        if (!strcasecmp(identifierrouting, "on"))
            conf->reverse_coa_identifiers = RSP_REVERSE_COA_IDENTIFIERS_ON;
        else if (!strcasecmp(identifierrouting, "off"))
            conf->reverse_coa_identifiers = RSP_REVERSE_COA_IDENTIFIERS_OFF;
        else if (!strcasecmp(identifierrouting, "log"))
            conf->reverse_coa_identifiers = RSP_REVERSE_COA_IDENTIFIERS_LOG;
        else
            debugx(1, DBG_ERR, "error in block %s, value of option ReverseCoAIdentifierRouting is %s, must be on, off or log", block, identifierrouting);
        if (conf->type == RAD_UDP || conf->nas_identifier || conf->add_operator_nas_id || conf->reverse_coa_sibling || !conf->reverse_coa_realms)
            debug(DBG_WARN, "warning! ReverseCoAIdentifierRouting in block %s is ignored: client %s is %s, not a proxy of a realm", block, conf->name,
                  conf->reverse_coa_sibling ? "a sibling" : !conf->reverse_coa_realms ? "without ReverseCoAOperatorRealm"
                                                                                      : "a NAS");
        free(identifierrouting);
    }

    if (conf->reverse_coa_max_identifiers && (conf->reverse_coa_max_identifiers < 64 || conf->reverse_coa_max_identifiers > 16384))
        debugx(1, DBG_ERR, "error in block %s, value of option ReverseCoAMaxIdentifiers is %ld, must be 64-16384", block, conf->reverse_coa_max_identifiers);

    if (conf->reverse_coa_timeout == 0)
        conf->reverse_coa_timeout = 30;
    else if (conf->reverse_coa_timeout < 10 || conf->reverse_coa_timeout > 120)
        debugx(1, DBG_ERR, "error in block %s, value of option reverseCoATimeout is %ld, must be 10-120", block, conf->reverse_coa_timeout);

    if (coaport == LONG_MIN)
        conf->coaport = 3799;
    else if (coaport < 1 || coaport > 65535)
        debugx(1, DBG_ERR, "error in block %s, value of option CoAPort is %ld, must be 1-65535", block, coaport);
    else
        conf->coaport = (uint16_t)coaport;

    if (!conf->confrewritein)
        conf->confrewritein = rewriteinalias;
    else
        free(rewriteinalias);

    if (conf->confrewritein) {
        conf->rewritein = getrewrite(conf->confrewritein, NULL);
        if (!conf->rewritein)
            debugx(1, DBG_ERR, "error in block %s, rewrite block %s not defined", block, conf->confrewritein);
    }
    if (!conf->rewritein)
        conf->rewritein = getrewrite("defaultClient", "default");

    if (conf->confrewriteout) {
        conf->rewriteout = getrewrite(conf->confrewriteout, NULL);
        if (!conf->rewriteout)
            debugx(1, DBG_ERR, "error in block %s, rewrite block %s not defined", block, conf->confrewriteout);
    }

    if (conf->confrewriteusername) {
        conf->rewriteusername = extractmodattr(conf->confrewriteusername);
        if (!conf->rewriteusername)
            debugx(1, DBG_ERR, "error in block %s, invalid RewriteAttributeValue", block);
    }

    if (!addhostport(&conf->hostports, conf->hostsrc, conf->pdef->portdefault, 1) ||
        !resolvehostports(conf->hostports, conf->hostaf, conf->pdef->socktype))
        debugx(1, DBG_ERR, "%s: resolve failed, exiting", __func__);

    if (!conf->secret) {
        if (!conf->pdef->secretdefault)
            debugx(1, DBG_ERR, "error in block %s, secret must be specified for transport type %s", block, conf->pdef->name);
        if (!(conf->secret = (unsigned char *)stringcopy(conf->pdef->secretdefault, 0)))
            debugx(1, DBG_ERR, "malloc failed");
    }
    conf->secret_len = unhex((char *)conf->secret, 1);

    if (conf->tlsconf) {
        for (entry = list_first(clconfs); entry; entry = list_next(entry)) {
            existing = (struct clsrvconf *)entry->data;

            if (existing->type == conf->type &&
                existing->tlsconf != conf->tlsconf &&
                hostportmatches(existing->hostports, conf->hostports, 0)) {

                debugx(1, DBG_ERR, "error in block %s, masked by overlapping (equal or less specific IP/prefix) client %s with different tls block", block, existing->name);
            }
        }
    }
    if (conf->pskkey) {
        conf->pskkeylen = unhex((char *)conf->pskkey, 1);
        if (conf->pskkeylen < PSK_MIN_LENGTH)
            debugx(1, DBG_ERR, "error in block %s, PSKkey must be at least %d bytes", block, PSK_MIN_LENGTH);
        if (!conf->pskid) {
            conf->pskid = stringcopy(conf->name, 0);
            debug(DBG_DBG, "confclientcb: using client name %s as PSKidentity", conf->name);
        }
        if (!verifyutf8((unsigned char *)conf->pskid, strlen(conf->pskid)))
            debugx(1, DBG_ERR, "error in block %s, PSKidentity must be a utf-8 string", block);
        if (strlen(conf->pskid) > PSK_ID_MAX_LENGTH)
            debugx(1, DBG_ERR, "error in block %s, PSKidentity must not be more than %d bytes", block, PSK_ID_MAX_LENGTH);
    }

    conf->lock = malloc(sizeof(pthread_mutex_t));
    if (!conf->lock)
        debugx(1, DBG_ERR, "malloc failed");

    pthread_mutex_init(conf->lock, NULL);
    if (!list_push(clconfs, conf))
        debugx(1, DBG_ERR, "malloc failed");
    return 1;
}

int compileserverconfig(struct clsrvconf *conf, const char *block) {
    /* in case conf is a (partially) shallow copy, clear some old pointer so we don't accidentially free them in case of errors */
    conf->hostports = NULL;
    conf->matchcertattrs = NULL;

    if (!confapplytls(conf, block, "defaultServer"))
        return 0;

    if (!conf->portsrc) {
        conf->portsrc = stringcopy(conf->pdef->portdefault, 0);
        if (!conf->portsrc) {
            debug(DBG_ERR, "malloc failed");
            return 0;
        }
    }

    if (conf->retryinterval == 255)
        conf->retryinterval = conf->pdef->retryintervaldefault;
    if (conf->retrycount == 255)
        conf->retrycount = conf->pdef->retrycountdefault;

    if (conf->confrewritein) {
        conf->rewritein = getrewrite(conf->confrewritein, NULL);
        if (!conf->rewritein) {
            debug(DBG_ERR, "error in block %s, rewrite block %s not defined", block, conf->confrewritein);
            return 0;
        }
    }
    if (!conf->rewritein)
        conf->rewritein = getrewrite("defaultServer", "default");

    if (conf->confrewriteout) {
        conf->rewriteout = getrewrite(conf->confrewriteout, NULL);
        if (!conf->rewriteout) {
            debug(DBG_ERR, "error in block %s, rewrite block %s not defined", block, conf->confrewriteout);
            return 0;
        }
    }

    if (!addhostport(&conf->hostports, conf->hostsrc, conf->portsrc, 0)) {
        debug(DBG_ERR, "error in block %s, failed to parse %s", block, *conf->hostsrc);
        return 0;
    }

    if (!resolvehostports(conf->hostports, conf->hostaf, conf->pdef->socktype)) {
        debug(DBG_ERR, "%s: resolve failed", __func__);
        return 0;
    }

    return 1;
}

int confserver_cb(struct gconffile **cf, void *arg, char *block, char *opt, char *val) {
    struct clsrvconf *conf, *resconf;
    char *conftype = NULL, *rewriteinalias = NULL, *statusserver = NULL;
    long int retryinterval = LONG_MIN, retrycount = LONG_MIN, idletimeout = LONG_MIN, addttl = LONG_MIN;
    uint8_t ipv4only = 0, ipv6only = 0, confmerged = 0;

    debug(DBG_DBG, "confserver_cb called for %s", block);

    conf = calloc(1, sizeof(struct clsrvconf));
    if (!conf) {
        debug(DBG_ERR, "malloc failed");
        return 0;
    }
    conf->loopprevention = UCHAR_MAX; /* Uninitialized.  */
    resconf = (struct clsrvconf *)arg;
    if (resconf) {
        conf->type = resconf->type;
        conf->hostaf = resconf->hostaf;
        conf->secret_len = resconf->secret_len;
        conf->pskkeylen = resconf->pskkeylen;
        conf->certnamecheck = resconf->certnamecheck;
        conf->addttl = resconf->addttl;
        conf->keepalive = resconf->keepalive;
        conf->statusserver = resconf->statusserver;
        conf->idletimeout = resconf->idletimeout;
        conf->loopprevention = resconf->loopprevention;
        conf->blockingstartup = resconf->blockingstartup;
        conf->sni = resconf->sni;
        conf->dtlsmtu = resconf->dtlsmtu;
        conf->reqmsgauth = resconf->reqmsgauth;
    } else {
        conf->hostaf = AF_UNSPEC;
        conf->certnamecheck = 1;
        conf->sni = options.sni;
        conf->reqmsgauth = options.reqmsgauth;
    }

    if (!getgenericconfig(cf, block,
                          "type", CONF_STR, &conftype,
                          "host", CONF_MSTR, &conf->hostsrc,
                          "IPv4Only", CONF_BLN, &ipv4only,
                          "IPv6Only", CONF_BLN, &ipv6only,
                          "port", CONF_STR, &conf->portsrc,
                          "source", CONF_MSTR, &conf->source,
                          "secret", CONF_STR_NOESC, &conf->secret,
#if defined(RADPROT_TLS) || defined(RADPROT_DTLS)
                          "tls", CONF_STR, &conf->tls,
                          "PSKidentity", CONF_STR, &conf->pskid,
                          "PSKkey", CONF_STR_NOESC, &conf->pskkey,
                          "MatchCertificateAttribute", CONF_MSTR, &conf->confmatchcertattrs,
                          "CertificateNameCheck", CONF_BLN, &conf->certnamecheck,
                          "CertificateCNCheck", CONF_BLN, &conf->certcncheck,
                          "ServerName", CONF_STR, &conf->servername,
#endif
                          "addTTL", CONF_LINT, &addttl,
                          "tcpKeepalive", CONF_BLN, &conf->keepalive,
                          "rewrite", CONF_STR, &rewriteinalias,
                          "rewriteIn", CONF_STR, &conf->confrewritein,
                          "rewriteOut", CONF_STR, &conf->confrewriteout,
                          "StatusServer", CONF_STR, &statusserver,
                          "RetryInterval", CONF_LINT, &retryinterval,
                          "RetryCount", CONF_LINT, &retrycount,
                          "IdleTimeout", CONF_LINT, &idletimeout,
                          "DynamicLookupCommand", CONF_STR, &conf->dynamiclookupcommand,
                          "LoopPrevention", CONF_BLN, &conf->loopprevention,
                          "BlockingStartup", CONF_BLN, &conf->blockingstartup,
                          "SNI", CONF_BLN, &conf->sni,
                          "SNIservername", CONF_STR, &conf->sniservername,
                          "DTLSForceMTU", CONF_LINT, &conf->dtlsmtu,
                          "requireMessageAuthenticator", CONF_BLN, &conf->reqmsgauth,
                          "acceptReverseCoA", CONF_BLN, &conf->accept_reverse_coa,
                          "reverseCoASibling", CONF_BLN, &conf->reverse_coa_sibling,
                          "NASidentifier", CONF_STR, &conf->nas_identifier,
                          NULL)) {
        debug(DBG_ERR, "configuration error");
        goto errexit;
    }

    conf->name = stringcopy(val, 0);
    if (conf->name && !conf->hostsrc) {
        conf->hostsrc = malloc(2 * sizeof(char *));
        if (conf->hostsrc) {
            conf->hostsrc[0] = stringcopy(val, 0);
            conf->hostsrc[1] = NULL;
        }
    }
    if (!conf->name || !conf->hostsrc || !conf->hostsrc[0]) {
        debug(DBG_ERR, "malloc failed");
        goto errexit;
    }

    if (!conftype) {
        if (!resconf) {
            debug(DBG_ERR, "error in block %s, option type missing", block);
            goto errexit;
        }
    } else {
        conf->type = protoname2int(conftype);
        if (conf->type == 255) {
            debug(DBG_ERR, "error in block %s, unknown transport %s", block, conftype);
            goto errexit;
        }
        free(conftype);
        conftype = NULL;
        conf->pdef = protodefs[conf->type];
    }

    if ((!resconf && config_hostaf("top level", options.ipv4only, options.ipv6only, &conf->hostaf) != 0) ||
        config_hostaf(block, ipv4only, ipv6only, &conf->hostaf)) {
        debug(DBG_ERR, "config error: ^");
        goto errexit;
    }

    if (!conf->confrewritein)
        conf->confrewritein = rewriteinalias;
    else
        free(rewriteinalias);
    rewriteinalias = NULL;

    if (retryinterval != LONG_MIN) {
        if (retryinterval < 1 || retryinterval > conf->pdef->retryintervalmax) {
            debug(DBG_ERR, "error in block %s, value of option RetryInterval is %ld, must be 1-%d", block, retryinterval, conf->pdef->retryintervalmax);
            goto errexit;
        }
        conf->retryinterval = (uint8_t)retryinterval;
    } else
        conf->retryinterval = 255;

    if (retrycount != LONG_MIN) {
        if (retrycount < 0 || retrycount > conf->pdef->retrycountmax) {
            debug(DBG_ERR, "error in block %s, value of option RetryCount is %ld, must be 0-%d", block, retrycount, conf->pdef->retrycountmax);
            goto errexit;
        }
        conf->retrycount = (uint8_t)retrycount;
    } else
        conf->retrycount = 255;

    if (idletimeout != LONG_MIN) {
        if (idletimeout < 0) {
            debug(DBG_ERR, "error in block %s, value of option IdleTimeout may not be negative", block);
            goto errexit;
        }
        conf->idletimeout = idletimeout;
    } else {
        if (conf->dynamiclookupcommand && !resconf) {
            conf->idletimeout = IDLE_TIMEOUT_DEFAULT;
        }
    }

    if (addttl != LONG_MIN) {
        if (addttl < 0 || addttl > 255) {
            debug(DBG_ERR, "error in block %s, value of option addTTL is %ld, must be 0-255", block, addttl);
            goto errexit;
        }
        conf->addttl = (uint8_t)addttl;
    }

    /* a sibling hands reverse coa over this connection, so it is accepted here */
    if (conf->reverse_coa_sibling)
        conf->accept_reverse_coa = 1;
    if (conf->accept_reverse_coa && conf->type != RAD_TLS && conf->type != RAD_DTLS) {
        debug(DBG_ERR, "error in block %s, %s only supported for tls and dtls", block, conf->reverse_coa_sibling ? "reverseCoASibling" : "acceptReverseCoA");
        goto errexit;
    }

    /* a server sending reverse coa needs the connection watched */
    if (conf->accept_reverse_coa && !statusserver)
        conf->statusserver = RSP_STATSRV_ON;
    if (statusserver) {
        if (strcasecmp(statusserver, "Off") == 0)
            conf->statusserver = RSP_STATSRV_OFF;
        else if (strcasecmp(statusserver, "On") == 0)
            conf->statusserver = RSP_STATSRV_ON;
        else if (strcasecmp(statusserver, "Minimal") == 0)
            conf->statusserver = RSP_STATSRV_MINIMAL;
        else if (strcasecmp(statusserver, "Auto") == 0)
            conf->statusserver = RSP_STATSRV_AUTO;
        else {
            debug(DBG_ERR, "config error in block %s: invalid StatusServer value: %s", block, statusserver);
            goto errexit;
        }
        free(statusserver);
        statusserver = NULL;
    }

    if (!conf->secret) {
        if (!resconf) {
            if (!conf->pdef->secretdefault) {
                debug(DBG_ERR, "error in block %s, secret must be specified for transport type %s", block, conf->pdef->name);
                goto errexit;
            }
            if (!(conf->secret = (unsigned char *)stringcopy(conf->pdef->secretdefault, 0))) {
                debug(DBG_ERR, "malloc failed");
                goto errexit;
            }
        }
    }
    if (conf->secret)
        conf->secret_len = unhex((char *)conf->secret, 1);

    if (conf->pskkey) {
        conf->pskkeylen = unhex((char *)conf->pskkey, 1);
        if (conf->pskkeylen < PSK_MIN_LENGTH) {
            debug(DBG_ERR, "error in block %s, PSKkey must be at least %d bytes", block, PSK_MIN_LENGTH);
            goto errexit;
        }
        if (!conf->pskid) {
            debug(DBG_ERR, "error in block %s, PSKidentity must be set to use PSK", block);
            goto errexit;
        }
        if (!verifyutf8((unsigned char *)conf->pskid, strlen(conf->pskid))) {
            debug(DBG_ERR, "error in block %s, PSKidentity must be a utf-8 string", block);
            goto errexit;
        }
        if (strlen(conf->pskid) > PSK_ID_MAX_LENGTH) {
            debug(DBG_ERR, "error in block %s, PSKidentity must not be more than %d bytes", block, PSK_ID_MAX_LENGTH);
            goto errexit;
        }
    }
    if (conf->sniservername)
        conf->sni = 1;

    if (resconf) {
        if (!mergesrvconf(resconf, conf))
            goto errexit;
        free(conf);
        conf = resconf;
        confmerged = 1;
    }

    if (resconf || !conf->dynamiclookupcommand) {
        if (!compileserverconfig(conf, block))
            goto errexit;
    }

    conf->lock = malloc(sizeof(pthread_mutex_t));
    if (!conf->lock)
        debugx(1, DBG_ERR, "malloc failed");
    pthread_mutex_init(conf->lock, NULL);

    if (resconf)
        return 1;

    if (!list_push(srvconfs, conf)) {
        debug(DBG_ERR, "malloc failed");
        goto errexit;
    }
    return 1;

errexit:
    free(conftype);
    free(rewriteinalias);
    free(statusserver);
    /* if conf was merged into resconf, don't free it */
    if (!confmerged)
        freeclsrvconf(conf);
    return 0;
}

int confrewrite_cb(struct gconffile **cf, void *arg, char *block, char *opt, char *val) {
    uint8_t whitelist_mode = 0;
    char **rmattrs = NULL, **rmvattrs = NULL;
    char **wlattrs = NULL, **wlvattrs = NULL;
    char **addattrs = NULL, **addvattrs = NULL;
    char **modattrs = NULL, **modvattrs = NULL;
    char **supattrs = NULL, **supvattrs = NULL;

    debug(DBG_DBG, "confrewrite_cb called for %s", block);

    if (!getgenericconfig(cf, block,
                          "whitelistMode", CONF_BLN, &whitelist_mode,
                          "removeAttribute", CONF_MSTR, &rmattrs,
                          "removeVendorAttribute", CONF_MSTR, &rmvattrs,
                          "whitelistAttribute", CONF_MSTR, &wlattrs,
                          "whitelistVendorAttribute", CONF_MSTR, &wlvattrs,
                          "addAttribute", CONF_MSTR_NOESC, &addattrs,
                          "addVendorAttribute", CONF_MSTR_NOESC, &addvattrs,
                          "modifyAttribute", CONF_MSTR, &modattrs,
                          "modifyVendorAttribute", CONF_MSTR, &modvattrs,
                          "supplementAttribute", CONF_MSTR_NOESC, &supattrs,
                          "supplementVendorAttribute", CONF_MSTR_NOESC, &supvattrs,
                          NULL))
        debugx(1, DBG_ERR, "configuration error");
    addrewrite(val, whitelist_mode, whitelist_mode ? wlattrs : rmattrs, whitelist_mode ? wlvattrs : rmvattrs,
               addattrs, addvattrs, modattrs, modvattrs, supattrs, supvattrs);

    freegconfmstr(whitelist_mode ? rmattrs : wlattrs);
    freegconfmstr(whitelist_mode ? rmvattrs : wlvattrs);

    return 1;
}

int confrealm_cb(struct gconffile **cf, void *arg, char *block, char *opt, char *val) {
    char **servers = NULL, **accservers = NULL, **coaservers = NULL, *msg = NULL;
    uint8_t accresp = 0, acclog = 0;

    debug(DBG_DBG, "confrealm_cb called for %s", block);

    if (!getgenericconfig(cf, block,
                          "server", CONF_MSTR, &servers,
                          "accountingServer", CONF_MSTR, &accservers,
                          "coaServer", CONF_MSTR, &coaservers,
                          "ReplyMessage", CONF_STR, &msg,
                          "AccountingResponse", CONF_BLN, &accresp,
                          "AccountingLog", CONF_BLN, &acclog,
                          NULL))
        debugx(1, DBG_ERR, "configuration error");

    if (!addrealm(realms, val, servers, accservers, coaservers, msg, accresp, acclog)) {
        debug(DBG_ERR, "failed to add %s", block);
        return 0;
    }
    return 1;
}

int setprotoopts(uint8_t type, char **listenargs, char **sourcearg) {
    struct commonprotoopts *protoopts;

    protoopts = malloc(sizeof(struct commonprotoopts));
    if (!protoopts)
        return 0;
    memset(protoopts, 0, sizeof(struct commonprotoopts));
    protoopts->listenargs = listenargs;
    protoopts->sourcearg = sourcearg;
    protodefs[type]->setprotoopts(protoopts);
    return 1;
}

void warnpskreuse(struct list_node *entry, struct clsrvconf *conf, char *type, uint8_t warnidentity) {
    for (; entry; entry = list_next(entry)) {
        struct clsrvconf *existing = (struct clsrvconf *)entry->data;
        if (existing->pskkey && existing->pskkeylen == conf->secret_len &&
            memcmp(existing->pskkey, conf->secret, conf->secret_len) == 0)
            debug(DBG_WARN, "WARNING: reuse of shared secrets as psk keys is NOT RECOMMENDED! (%s %s vs %s)", type, conf->name, existing->name);
        if (!conf->pskkey)
            continue;
        if (existing->secret_len == conf->pskkeylen &&
            memcmp(existing->secret, conf->pskkey, conf->pskkeylen) == 0)
            debug(DBG_WARN, "WARNING: reuse of shared secrets as psk keys is NOT RECOMMENDED! (%s %s vs %s)", type, conf->name, existing->name);
        if (existing->pskkey && existing->pskkeylen == conf->pskkeylen &&
            memcmp(existing->pskkey, conf->pskkey, conf->pskkeylen) == 0)
            debug(DBG_WARN, "WARNING: reuse of psk keys is NOT RECOMMENDED! (%s %s vs %s)", type, conf->name, existing->name);

        if (warnidentity && existing->pskid && strcmp(existing->pskid, conf->pskid) == 0)
            debug(DBG_WARN, "WARNING: reuse of psk identities is NOT RECOMMENDED! (%s %s vs %s)", type, conf->name, existing->name);
    }
}

void warnsecretlength(struct clsrvconf *conf, char *type) {
    if ((conf->type == RAD_UDP || conf->type == RAD_TCP) && conf->secret_len <= RSP_SECRET_LEN_WARN)
        debug(DBG_WARN, "warning! shared secret should be at least %d characters long! (block %s %s)", RSP_SECRET_LEN_WARN, type, conf->name);
}

void getmainconfig(const char *configfile) {
    long int addttl = LONG_MIN, loglevel = LONG_MIN;
    struct gconffile *cfs;
    char **listenargs[RAD_PROTOCOUNT];
    char **sourceargs[RAD_PROTOCOUNT];
    char *log_mac_str = NULL;
    char *log_key_str = NULL;
    char *reverse_coa_token_key_str = NULL;
    char *reverse_coa_identifiers_str = NULL;
    uint8_t reverse_coa_retry_on_nak = 1;
    uint8_t reverse_coa_retry_on_403 = 0;
    struct list_node *entry;
    struct clsrvconf *conf;
    uint8_t *fticks_reporting_str = NULL;
    uint8_t *fticks_mac_str = NULL;
    uint8_t *fticks_key_str = NULL;
    int i;

    cfs = openconfigfile(configfile);
    memset(&options, 0, sizeof(options));
    memset(&listenargs, 0, sizeof(listenargs));
    memset(&sourceargs, 0, sizeof(sourceargs));
    options.logfullusername = 1;
    options.verifyeap = 1;
    options.protocolerror = 1;

    clconfs = list_create();
    if (!clconfs)
        debugx(1, DBG_ERR, "malloc failed");

    srvconfs = list_create();
    if (!srvconfs)
        debugx(1, DBG_ERR, "malloc failed");

    realms = list_create();
    if (!realms)
        debugx(1, DBG_ERR, "malloc failed");

    init_reverse_coa();

    if (!getgenericconfig(
            &cfs, NULL,
#ifdef RADPROT_UDP
            "ListenUDP", CONF_MSTR, &listenargs[RAD_UDP],
            "SourceUDP", CONF_MSTR, &sourceargs[RAD_UDP],
#endif
#ifdef RADPROT_TCP
            "ListenTCP", CONF_MSTR, &listenargs[RAD_TCP],
            "SourceTCP", CONF_MSTR, &sourceargs[RAD_TCP],
#endif
#ifdef RADPROT_TLS
            "ListenTLS", CONF_MSTR, &listenargs[RAD_TLS],
            "SourceTLS", CONF_MSTR, &sourceargs[RAD_TLS],
#endif
#ifdef RADPROT_DTLS
            "ListenDTLS", CONF_MSTR, &listenargs[RAD_DTLS],
            "SourceDTLS", CONF_MSTR, &sourceargs[RAD_DTLS],
#endif
            "PidFile", CONF_STR, &options.pidfile,
            "TTLAttribute", CONF_STR, &options.ttlattr,
            "addTTL", CONF_LINT, &addttl,
            "LogLevel", CONF_LINT, &loglevel,
            "LogDestination", CONF_STR, &options.logdestination,
            "LogThreadId", CONF_BLN, &options.logtid,
            "LogMAC", CONF_STR, &log_mac_str,
            "LogKey", CONF_STR, &log_key_str,
            "ReverseCoATokenKey", CONF_STR_NOESC, &reverse_coa_token_key_str,
            "ReverseCoARetryOnNak", CONF_BLN, &reverse_coa_retry_on_nak,
            "ReverseCoARetryOn403", CONF_BLN, &reverse_coa_retry_on_403,
            "ReverseCoAIdentifierRouting", CONF_STR, &reverse_coa_identifiers_str,
            "LogFullUsername", CONF_BLN, &options.logfullusername,
            "LoopPrevention", CONF_BLN, &options.loopprevention,
            "Client", CONF_CBK, confclient_cb, NULL,
            "Server", CONF_CBK, confserver_cb, NULL,
            "Realm", CONF_CBK, confrealm_cb, NULL,
#if defined(RADPROT_TLS) || defined(RADPROT_DTLS)
            "TLS", CONF_CBK, conftls_cb, NULL,
#endif
            "Rewrite", CONF_CBK, confrewrite_cb, NULL,
            "FTicksReporting", CONF_STR, &fticks_reporting_str,
            "FTicksMAC", CONF_STR, &fticks_mac_str,
            "FTicksKey", CONF_STR, &fticks_key_str,
            "FTicksSyslogFacility", CONF_STR, &options.ftickssyslogfacility,
            "FTicksPrefix", CONF_STR, &options.fticksprefix,
            "IPv4Only", CONF_BLN, &options.ipv4only,
            "IPv6Only", CONF_BLN, &options.ipv6only,
            "SNI", CONF_BLN, &options.sni,
            "VerifyEAP", CONF_BLN, &options.verifyeap,
            "requireMessageAuthenticator", CONF_BLN, &options.reqmsgauth,
            "ProtocolError", CONF_BLN, &options.protocolerror,
            NULL))
        debugx(1, DBG_ERR, "configuration error");

    if (loglevel != LONG_MIN) {
        if (loglevel < 1 || loglevel > 5)
            debugx(1, DBG_ERR, "error in %s, value of option LogLevel is %d, must be 1, 2, 3, 4 or 5", configfile, loglevel);
        options.loglevel = (uint8_t)loglevel;
    }
    reverse_coa_setretry(reverse_coa_retry_on_nak);
    reverse_coa_setretry403(reverse_coa_retry_on_403);
    if (reverse_coa_token_key_str != NULL) {
        if (strlen(reverse_coa_token_key_str) < 16)
            debugx(1, DBG_ERR, "error in %s, ReverseCoATokenKey must be at least 16 characters", configfile);
        reverse_coa_settokenkey(reverse_coa_token_key_str);
        free(reverse_coa_token_key_str);
    }
    options.reverse_coa_identifiers = RSP_REVERSE_COA_IDENTIFIERS_ON;
    if (reverse_coa_identifiers_str != NULL) {
        if (!strcasecmp(reverse_coa_identifiers_str, "on"))
            options.reverse_coa_identifiers = RSP_REVERSE_COA_IDENTIFIERS_ON;
        else if (!strcasecmp(reverse_coa_identifiers_str, "off"))
            options.reverse_coa_identifiers = RSP_REVERSE_COA_IDENTIFIERS_OFF;
        else if (!strcasecmp(reverse_coa_identifiers_str, "log"))
            options.reverse_coa_identifiers = RSP_REVERSE_COA_IDENTIFIERS_LOG;
        else
            debugx(1, DBG_ERR, "error in %s, value of option ReverseCoAIdentifierRouting is %s, must be on, off or log", configfile, reverse_coa_identifiers_str);
        free(reverse_coa_identifiers_str);
    }
    /* the client blocks were read in the same pass, before or after this option: the
       default applies to the ones that did not set it only now */
    for (entry = list_first(clconfs); entry; entry = list_next(entry)) {
        conf = (struct clsrvconf *)entry->data;
        if (conf->reverse_coa_identifiers == RSP_REVERSE_COA_IDENTIFIERS_UNSET)
            conf->reverse_coa_identifiers = options.reverse_coa_identifiers;
    }
    if (log_mac_str != NULL) {
        if (strcasecmp(log_mac_str, "Static") == 0)
            options.log_mac = RSP_MAC_STATIC;
        else if (strcasecmp(log_mac_str, "Original") == 0)
            options.log_mac = RSP_MAC_ORIGINAL;
        else if (strcasecmp(log_mac_str, "VendorHashed") == 0)
            options.log_mac = RSP_MAC_VENDOR_HASHED;
        else if (strcasecmp(log_mac_str, "VendorKeyHashed") == 0)
            options.log_mac = RSP_MAC_VENDOR_KEY_HASHED;
        else if (strcasecmp(log_mac_str, "FullyHashed") == 0)
            options.log_mac = RSP_MAC_FULLY_HASHED;
        else if (strcasecmp(log_mac_str, "FullyKeyHashed") == 0)
            options.log_mac = RSP_MAC_FULLY_KEY_HASHED;
        else {
            debugx(1, DBG_ERR, "config error: invalid LogMAC value: %s", log_mac_str);
        }
        if (log_key_str != NULL) {
            options.log_key = (uint8_t *)log_key_str;
        } else if ((options.log_mac == RSP_MAC_VENDOR_KEY_HASHED ||
                    options.log_mac == RSP_MAC_FULLY_KEY_HASHED)) {
            debugx(1, DBG_ERR, "config error: LogMAC %s requires LogKey to be set.", log_mac_str);
        }
        free(log_mac_str);
    } else {
        options.log_mac = RSP_MAC_ORIGINAL;
    }

    if (addttl != LONG_MIN) {
        if (addttl < 0 || addttl > 255)
            debugx(1, DBG_ERR, "error in %s, value of option addTTL is %d, must be 0-255", configfile, addttl);
        options.addttl = (uint8_t)addttl;
    }
    if (!setttlattr(&options, DEFAULT_TTL_ATTR))
        debugx(1, DBG_ERR, "Failed to set TTLAttribute, exiting");

    if (!options.fticksprefix)
        options.fticksprefix = DEFAULT_FTICKS_PREFIX;
    fticks_configure(&options, &fticks_reporting_str, &fticks_mac_str,
                     &fticks_key_str);

    for (i = 0; i < RAD_PROTOCOUNT; i++)
        if (listenargs[i] || sourceargs[i])
            setprotoopts(i, listenargs[i], sourceargs[i]);
}

void getargs(int argc, char **argv, uint8_t *foreground, uint8_t *pretend, uint8_t *loglevel, char **configfile, char **pidfile) {
    int c;

    while ((c = getopt(argc, argv, "c:d:i:fpv")) != -1) {
        switch (c) {
        case 'c':
            *configfile = optarg;
            break;
        case 'd':
            if (strlen(optarg) != 1 || *optarg < '1' || *optarg > '5')
                debugx(1, DBG_ERR, "Debug level must be 1, 2, 3, 4 or 5, not %s", optarg);
            *loglevel = *optarg - '0';
            break;
        case 'f':
            *foreground = 1;
            break;
        case 'i':
            *pidfile = optarg;
            break;
        case 'p':
            *pretend = 1;
            break;
        case 'v':
            debug(DBG_ERR, "radsecproxy revision %s", PACKAGE_VERSION);
#if defined(RADPROT_TLS) || defined(RADPROT_DTLS)
            debug(DBG_ERR, "using %s", SSLeay_version(SSLEAY_VERSION));
#endif
            debug(DBG_ERR, "This binary was built with support for the following transports:");
#ifdef RADPROT_UDP
            debug(DBG_ERR, "  UDP");
#endif
#ifdef RADPROT_TCP
            debug(DBG_ERR, "  TCP");
#endif
#ifdef RADPROT_TLS
            debug(DBG_ERR, "  TLS");
#endif
#ifdef RADPROT_DTLS
            debug(DBG_ERR, "  DTLS");
#endif
            exit(0);
        default:
            goto usage;
        }
    }
    if (!(argc - optind))
        return;

usage:
    debugx(1, DBG_ERR, "Usage:\n%s [ -c configfile ] [ -d debuglevel ] [ -f ] [ -i pidfile ] [ -p ] [ -v ]", argv[0]);
}

#ifdef SYS_SOLARIS
int daemon(int a, int b) {
    int i;

    if (fork())
        exit(0);

    setsid();

    for (i = 0; i < 3; i++) {
        close(i);
        open("/dev/null", O_RDWR);
    }
    return 1;
}
#endif

void revalidateconnections(void) {
    struct list_node *entry, *client_entry, *subrealm_entry, *conf_entry;
    struct clsrvconf *conf;

    debug(DBG_DBG, "revalidateconnections: revalidating clients");
    for (entry = list_first(clconfs); entry; entry = list_next(entry)) {
        struct clsrvconf *clconf = (struct clsrvconf *)entry->data;
        if (!(clconf->type == RAD_TLS || clconf->type == RAD_DTLS))
            continue;
        pthread_mutex_lock(clconf->lock);
        for (client_entry = list_first(clconf->clients); client_entry; client_entry = list_next(client_entry))
            terminateinvalidclient((struct client *)client_entry->data);
        pthread_mutex_unlock(clconf->lock);
    }
    debug(DBG_DBG, "revalidateconnections: revalidating servers");
    for (entry = list_first(srvconfs); entry; entry = list_next(entry)) {
        struct clsrvconf *srvconf = (struct clsrvconf *)entry->data;
        if (!(srvconf->type == RAD_TLS || srvconf->type == RAD_DTLS))
            continue;
        terminateinvalidserver(srvconf->servers);
    }
    debug(DBG_DBG, "revalidateconnections: revalidating dynamic servers");
    for (entry = list_first(realms); entry; entry = list_next(entry)) {
        struct realm *realm = (struct realm *)entry->data;
        pthread_mutex_lock(&realm->mutex);
        for (subrealm_entry = list_first(realm->subrealms); subrealm_entry; subrealm_entry = list_next(subrealm_entry)) {
            struct realm *subrealm = (struct realm *)subrealm_entry->data;
            pthread_mutex_lock(&subrealm->mutex);
            for (conf_entry = list_first(subrealm->srvconfs); conf_entry; conf_entry = list_next(conf_entry)) {
                conf = (struct clsrvconf *)conf_entry->data;
                if (!(conf->type == RAD_TLS || conf->type == RAD_DTLS))
                    continue;
                if (conf->servers && conf->servers->dynamiclookuparg)
                    terminateinvalidserver(conf->servers);
            }
            for (conf_entry = list_first(subrealm->accsrvconfs); conf_entry; conf_entry = list_next(conf_entry)) {
                conf = (struct clsrvconf *)conf_entry->data;
                if (!(conf->type == RAD_TLS || conf->type == RAD_DTLS))
                    continue;
                if (conf->servers && conf->servers->dynamiclookuparg)
                    terminateinvalidserver(conf->servers);
            }
            pthread_mutex_unlock(&subrealm->mutex);
        }
        pthread_mutex_unlock(&realm->mutex);
    }
}

void *sighandler(void *arg) {
    sigset_t sigset;
    int sig;

    for (;;) {
        sigemptyset(&sigset);
        sigaddset(&sigset, SIGHUP);
        sigaddset(&sigset, SIGPIPE);
        sigwait(&sigset, &sig);
        switch (sig) {
        case 0:
            /* completely ignoring this */
            break;
        case SIGHUP:
            debug(DBG_INFO, "sighandler: got SIGHUP");
            debug_reopen_log();
#if defined(RADPROT_TLS) || defined(RADPROT_DTLS)
            tlsreload();
            revalidateconnections();
#endif
            break;
        case SIGPIPE:
            debug(DBG_WARN, "sighandler: got SIGPIPE, TLS write error?");
            break;
        default:
            debug(DBG_WARN, "sighandler: ignoring signal %d", sig);
        }
    }
}

int createpidfile(const char *pidfile) {
    int r = 0;
    FILE *f = fopen(pidfile, "w");
    if (f)
        r = fprintf(f, "%ld\n", (long)getpid());
    return f && !fclose(f) && r >= 0;
}

int radsecproxy_main(int argc, char **argv) {
    pthread_t sigth, sweepth;
    sigset_t sigset;
    size_t stacksize;
    struct list_node *entry;
    uint8_t foreground = 0, pretend = 0, loglevel = 0;
    char *configfile = NULL, *pidfile = NULL;
    struct clsrvconf *srvconf;
    int i;

    debug_init("radsecproxy");
    debug_set_level(DEBUG_LEVEL);

    if (pthread_attr_init(&pthread_attr))
        debugx(1, DBG_ERR, "pthread_attr_init failed");
#if defined(PTHREAD_STACK_MIN)
    stacksize = THREAD_STACK_SIZE > PTHREAD_STACK_MIN ? THREAD_STACK_SIZE : PTHREAD_STACK_MIN;
#else
    stacksize = THREAD_STACK_SIZE;
#endif
    if (pthread_attr_setstacksize(&pthread_attr, stacksize))
        debug(DBG_WARN, "pthread_attr_setstacksize failed! Using system default. Memory footprint might be increased!");
#if defined(HAVE_MALLOPT)
    if (mallopt(M_TRIM_THRESHOLD, 4 * 1024) != 1)
        debug(DBG_WARN, "mallopt M_TRIM_THRESHOLD failed");
#endif

    for (i = 0; i < RAD_PROTOCOUNT; i++)
        protodefs[i] = protoinits[i](i);

    /* needed even if no TLS/DTLS transport */
    randinit();

#if defined(RADPROT_TLS) || defined(RADPROT_DTLS)
    sslinit();
#endif

    getargs(argc, argv, &foreground, &pretend, &loglevel, &configfile, &pidfile);
    if (loglevel)
        debug_set_level(loglevel);
    getmainconfig(configfile ? configfile : CONFIG_MAIN);
    if (loglevel)
        options.loglevel = loglevel;
    else if (options.loglevel)
        debug_set_level(options.loglevel);
    if (!foreground) {
        debug_set_destination(options.logdestination
                                  ? options.logdestination
                                  : "x-syslog:",
                              LOG_TYPE_DEBUG);
    }
    free(options.logdestination);
    if (options.ftickssyslogfacility) {
        debug_set_destination(options.ftickssyslogfacility,
                              LOG_TYPE_FTICKS);
        free(options.ftickssyslogfacility);
    }
    if (options.logtid)
        debug_tid_on();
    if (!pretend)
        debug_reopen_log();

    if (!list_first(clconfs))
        debugx(1, DBG_ERR, "No clients configured, nothing to do, exiting");
    if (!list_first(realms))
        debugx(1, DBG_ERR, "No realms configured, nothing to do, exiting");

    for (entry = list_first(clconfs); entry; entry = list_next(entry)) {
        warnpskreuse(list_next(entry), (struct clsrvconf *)entry->data, "client", 1);
        warnsecretlength((struct clsrvconf *)entry->data, "client");
    }
    for (entry = list_first(srvconfs); entry; entry = list_next(entry)) {
        warnpskreuse(list_next(entry), (struct clsrvconf *)entry->data, "server", 0);
        warnsecretlength((struct clsrvconf *)entry->data, "server");
    }
    /* once the log level is the configured one: advice at info level at a start, as a
       warning when only pretending */
    reverse_coa_check_config(clconfs, pretend ? DBG_WARN : DBG_INFO);

    if (pretend)
        debugx(0, DBG_ERR, "All OK so far; exiting since only pretending");

    fflush(NULL);
    if (!foreground && (daemon(1, 0) < 0))
        debugx(1, DBG_ERR, "daemon() failed: %s", strerror(errno));

    if (!pidfile)
        pidfile = options.pidfile;
    if (pidfile && !createpidfile(pidfile))
        debugx(1, DBG_ERR, "failed to create pidfile %s: %s", pidfile, strerror(errno));

    debug_timestamp_on();
    debug(DBG_ERR, "radsecproxy %s starting", PACKAGE_VERSION);

    sigemptyset(&sigset);
    /* exit on all but SIGHUP|SIGPIPE, ignore more? */
    sigaddset(&sigset, SIGHUP);
    sigaddset(&sigset, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &sigset, NULL);
    if (pthread_create(&sigth, &pthread_attr, sighandler, NULL))
        debugx(1, DBG_ERR, "pthread_create failed: sighandler");

    for (entry = list_first(srvconfs); entry; entry = list_next(entry)) {
        srvconf = (struct clsrvconf *)entry->data;
        if (srvconf->dynamiclookupcommand)
            continue;
        if (srvconf->idletimeout > 0)
            continue;
        if (!addserver(srvconf, NULL))
            debugx(1, DBG_ERR, "failed to add server");
    }

    for (i = 0; i < RAD_PROTOCOUNT; i++) {
        if (!protodefs[i])
            continue;
        if (protodefs[i]->initextra)
            protodefs[i]->initextra();
        if (find_clconf_type(i, NULL))
            createlisteners(i);
    }
    reverse_coa_setttl(options.ttlattrtype);
    if (pthread_create(&sweepth, &pthread_attr, reverse_coa_sweeper, NULL))
        debugx(1, DBG_ERR, "pthread_create failed: reverse coa sweeper");

    debug(DBG_INFO, "radsecproxy startup complete");

    /* just hang around doing nothing, anything to do here? */
    for (;;)
        sleep(1000);
}

/* Local Variables: */
/* c-file-style: "stroustrup" */
/* End: */
