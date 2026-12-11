
/*
 * Copyright (C) 2023 Web Server LLC
 * Copyright (C) Maxim Dounin
 * Copyright (C) Nginx, Inc.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


typedef struct {
    ngx_uint_t                         max_cached;
    ngx_uint_t                         requests;
    ngx_msec_t                         time;
    ngx_msec_t                         timeout;

    ngx_queue_t                        cache;
    ngx_queue_t                        free;

    ngx_http_upstream_init_pt          original_init_upstream;
    ngx_http_upstream_init_peer_pt     original_init_peer;

} ngx_http_upstream_keepalive_srv_conf_t;


typedef struct {
    ngx_http_upstream_keepalive_srv_conf_t  *conf;

    ngx_queue_t                        queue;
    ngx_connection_t                  *connection;

    socklen_t                          socklen;
    ngx_sockaddr_t                     sockaddr;

    ngx_int_t                       (*create_request)(ngx_http_request_t *r);
#if (NGX_HTTP_SSL || NGX_COMPAT)
    ngx_http_complex_value_t          *ssl_name;
#endif

#if (NGX_API && NGX_HTTP_UPSTREAM_ZONE)
    ngx_http_upstream_rr_peers_t      *rr_peers;
#endif

} ngx_http_upstream_keepalive_cache_t;


static ngx_int_t ngx_http_upstream_init_keepalive_peer(ngx_http_request_t *r,
    ngx_http_upstream_srv_conf_t *us);
static ngx_int_t ngx_http_upstream_connect_keepalive_peer(
    ngx_peer_connection_t *pc, void *data);
static void ngx_http_upstream_close_keepalive_peer(ngx_peer_connection_t *pc,
    void *data, ngx_uint_t state);
#if (NGX_HTTP_V3)
static ngx_inline ngx_int_t ngx_http_upstream_keepalive_v3_gone(
    ngx_connection_t *c);
#endif

static ngx_int_t ngx_http_upstream_keepalive_connection_stale(
    ngx_connection_t *c);
static void ngx_http_upstream_keepalive_dummy_handler(ngx_event_t *ev);
static void ngx_http_upstream_keepalive_close_handler(ngx_event_t *ev);
static void ngx_http_upstream_keepalive_close(ngx_connection_t *c);

static void *ngx_http_upstream_keepalive_create_conf(ngx_conf_t *cf);
static char *ngx_http_upstream_keepalive(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);


static ngx_command_t  ngx_http_upstream_keepalive_commands[] = {

    { ngx_string("keepalive"),
      NGX_HTTP_UPS_CONF|NGX_CONF_TAKE1,
      ngx_http_upstream_keepalive,
      NGX_HTTP_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("keepalive_time"),
      NGX_HTTP_UPS_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_upstream_keepalive_srv_conf_t, time),
      NULL },

    { ngx_string("keepalive_timeout"),
      NGX_HTTP_UPS_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_upstream_keepalive_srv_conf_t, timeout),
      NULL },

    { ngx_string("keepalive_requests"),
      NGX_HTTP_UPS_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_SRV_CONF_OFFSET,
      offsetof(ngx_http_upstream_keepalive_srv_conf_t, requests),
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_upstream_keepalive_module_ctx = {
    NULL,                                  /* preconfiguration */
    NULL,                                  /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    ngx_http_upstream_keepalive_create_conf, /* create server configuration */
    NULL,                                  /* merge server configuration */

    NULL,                                  /* create location configuration */
    NULL                                   /* merge location configuration */
};


ngx_module_t  ngx_http_upstream_keepalive_module = {
    NGX_MODULE_V1,
    &ngx_http_upstream_keepalive_module_ctx, /* module context */
    ngx_http_upstream_keepalive_commands,    /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_int_t
ngx_http_upstream_init_keepalive(ngx_conf_t *cf,
    ngx_http_upstream_srv_conf_t *us)
{
    ngx_uint_t                               i;
    ngx_http_upstream_keepalive_srv_conf_t  *kcf;
    ngx_http_upstream_keepalive_cache_t     *cached;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, cf->log, 0,
                   "init keepalive");

    kcf = ngx_http_conf_upstream_srv_conf(us,
                                          ngx_http_upstream_keepalive_module);

    ngx_conf_init_msec_value(kcf->time, 3600000);
    ngx_conf_init_msec_value(kcf->timeout, 60000);
    ngx_conf_init_uint_value(kcf->requests, 1000);

    if (kcf->original_init_upstream(cf, us) != NGX_OK) {
        return NGX_ERROR;
    }

    kcf->original_init_peer = us->peer.init;

    us->peer.init = ngx_http_upstream_init_keepalive_peer;

    /* allocate cache items and add to free queue */

    cached = ngx_pcalloc(cf->pool,
                sizeof(ngx_http_upstream_keepalive_cache_t) * kcf->max_cached);
    if (cached == NULL) {
        return NGX_ERROR;
    }

    ngx_queue_init(&kcf->cache);
    ngx_queue_init(&kcf->free);

    for (i = 0; i < kcf->max_cached; i++) {
        ngx_queue_insert_head(&kcf->free, &cached[i].queue);
        cached[i].conf = kcf;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_upstream_init_keepalive_peer(ngx_http_request_t *r,
    ngx_http_upstream_srv_conf_t *us)
{
    ngx_http_upstream_keepalive_srv_conf_t  *kcf;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "init keepalive peer");

    kcf = ngx_http_conf_upstream_srv_conf(us,
                                          ngx_http_upstream_keepalive_module);

    if (kcf->original_init_peer(r, us) != NGX_OK) {
        return NGX_ERROR;
    }

    r->upstream->peer.connect = ngx_http_upstream_connect_keepalive_peer;
    r->upstream->peer.close = ngx_http_upstream_close_keepalive_peer;

    return NGX_OK;
}


static ngx_int_t
ngx_http_upstream_connect_keepalive_peer(ngx_peer_connection_t *pc, void *data)
{
    ngx_http_request_t                      *r;
    ngx_http_upstream_keepalive_cache_t     *item;
    ngx_http_upstream_keepalive_srv_conf_t  *kcf;

    ngx_queue_t       *q, *cache, *next;
    ngx_connection_t  *c;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, pc->log, 0,
                   "connect keepalive peer");

    r = pc->ctx;

    kcf = ngx_http_conf_upstream_srv_conf(r->upstream->upstream,
                                          ngx_http_upstream_keepalive_module);

    /* search cache for suitable connection */

    cache = &kcf->cache;

    for (q = ngx_queue_head(cache);
         q != ngx_queue_sentinel(cache);
         q = next)
    {
        next = ngx_queue_next(q);

        item = ngx_queue_data(q, ngx_http_upstream_keepalive_cache_t, queue);
        c = item->connection;

        if (ngx_memn2cmp((u_char *) &item->sockaddr, (u_char *) pc->sockaddr,
                         item->socklen, pc->socklen)
            == 0)
        {
            /*
             * The connection may only be reused by a request that speaks
             * the same protocol over the same transport: the cache keeps
             * both TCP connections and QUIC streams, plain and TLS
             * connections, and connections carrying different protocols
             * (HTTP/1.x, HTTP/2, HTTP/3, HTTP/0.9 over QUIC, DNS).
             * The same usage, on the other hand, may legitimately switch
             * transports (see ngx_http_doh_reinit_request()).
             */

#if (NGX_HTTP_V3)
            if ((c->quic != NULL) != (r->upstream->h3 != 0)) {
                continue;
            }
#endif

#if (NGX_HTTP_SSL || NGX_COMPAT)
            if ((c->ssl != NULL) != (r->upstream->ssl != 0)) {
                continue;
            }

            if (item->ssl_name != r->upstream->conf->ssl_name) {
                continue;
            }
#endif

            if (item->create_request != r->upstream->create_request) {
                continue;
            }

            ngx_queue_remove(q);
            ngx_queue_insert_head(&kcf->free, q);

#if (NGX_API && NGX_HTTP_UPSTREAM_ZONE)
            if (item->rr_peers) {
                (void) ngx_atomic_fetch_add(&item->rr_peers->stats.keepalive,
                                            -1);
            }
#endif

            /*
             * The idle close handler evicts a cached connection as soon as
             * the upstream sends anything (e.g. a GOAWAY frame).  It may not
             * have run yet though, so re-check the socket to avoid reusing
             * a connection that has already become unusable.
             *
             * The cache item has already been evicted above and the iteration
             * continues with the saved next queue node, so it is safe to
             * close the connection and search on.
             */

#if (NGX_HTTP_V3)
            if (!c->quic)
#endif
            {
                if (ngx_http_upstream_keepalive_connection_stale(c)) {
                    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, pc->log, 0,
                                   "keepalive connection is stale, "
                                   "closing connection");
                    ngx_http_upstream_keepalive_close(c);
                    continue;
                }
            }

#if (NGX_HTTP_V3)
            if (ngx_http_upstream_keepalive_v3_gone(c)) {
                ngx_log_debug0(NGX_LOG_DEBUG_HTTP, pc->log, 0,
                               "keepalive upstream sent GOAWAY, "
                               "closing connection");
                ngx_http_upstream_keepalive_close(c);
                continue;
            }
#endif

            goto found;
        }
    }

    return ngx_event_connect(pc, pc->data);

found:

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, pc->log, 0,
                   "connect keepalive peer: using connection %p", c);

#if (NGX_HTTP_V3)
    if (c->quic) {
        pc->connection = c->quic->parent;
        pc->cached = 1;

        ngx_http_v3_upstream_close_request_stream(c, 1);

        return NGX_OK;
    }
#endif

    c->idle = 0;
    c->sent = 0;
    c->data = NULL;
    c->log = pc->log;
    c->read->log = pc->log;
    c->write->log = pc->log;
    c->pool->log = pc->log;

    if (c->read->timer_set) {
        ngx_del_timer(c->read);
    }

    pc->connection = c;
    pc->cached = 1;

    return NGX_OK;
}


static void
ngx_http_upstream_close_keepalive_peer(ngx_peer_connection_t *pc, void *data,
    ngx_uint_t state)
{
    ngx_http_request_t                      *r;
    ngx_http_upstream_keepalive_cache_t     *item;
    ngx_http_upstream_keepalive_srv_conf_t  *kcf;

    ngx_uint_t            requests;
    ngx_queue_t          *q;
    ngx_connection_t     *c;
    ngx_http_upstream_t  *u;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, pc->log, 0,
                   "close keepalive peer");

    /* cache valid connections */

    r = pc->ctx;

    u = r->upstream;

    kcf = ngx_http_conf_upstream_srv_conf(u->upstream,
                                          ngx_http_upstream_keepalive_module);
    c = pc->connection;

    if (c == NULL) {
        return;
    }

    if (state & NGX_PEER_FAILED
        || c == NULL
#if (NGX_HTTP_V3)
        /* quic stream is done when using: ok to have EOF/write err */
        || (c->quic == NULL && c->read->eof)
        || (c->quic == NULL && c->write->error)
        || c->type == SOCK_DGRAM
#else
        || c->read->eof
        || c->write->error
#endif
        || c->read->error
        || c->read->timedout
        || c->write->timedout)
    {
        return;
    }

#if (NGX_HTTP_V3)
    if (c->quic) {
        if (ngx_http_upstream_keepalive_v3_gone(c)) {
            return;
        }

        requests = c->quic->parent->requests;

    } else {
        requests = c->requests;
    }
#else
    requests = c->requests;
#endif

    if (requests >= kcf->requests) {
        return;
    }

    if (ngx_current_msec - c->start_time > kcf->time) {
        return;
    }

    if (!u->keepalive) {
        return;
    }

    if (!u->request_body_sent) {
        return;
    }

    if (ngx_terminate || ngx_exiting) {
        return;
    }

    if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
        return;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, pc->log, 0,
                   "close keepalive peer: saving connection %p", c);

    if (ngx_queue_empty(&kcf->free)) {

        q = ngx_queue_last(&kcf->cache);
        ngx_queue_remove(q);

        item = ngx_queue_data(q, ngx_http_upstream_keepalive_cache_t, queue);

        ngx_http_upstream_keepalive_close(item->connection);

#if (NGX_API && NGX_HTTP_UPSTREAM_ZONE)
        if (item->rr_peers) {
            (void) ngx_atomic_fetch_add(&item->rr_peers->stats.keepalive, -1);
        }
#endif

    } else {
        q = ngx_queue_head(&kcf->free);
        ngx_queue_remove(q);

        item = ngx_queue_data(q, ngx_http_upstream_keepalive_cache_t, queue);
    }

    ngx_queue_insert_head(&kcf->cache, q);

#if (NGX_API && NGX_HTTP_UPSTREAM_ZONE)
    if (u->upstream->shm_zone != NULL) {
        item->rr_peers = u->upstream->peer.data;
        (void) ngx_atomic_fetch_add(&item->rr_peers->stats.keepalive, 1);
    }
#endif

    item->connection = c;
    item->create_request = u->create_request;
#if (NGX_HTTP_SSL || NGX_COMPAT)
    item->ssl_name = u->conf->ssl_name;
#endif

    pc->connection = NULL;

    c->read->delayed = 0;
    ngx_add_timer(c->read, kcf->timeout);

    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }

    c->write->handler = ngx_http_upstream_keepalive_dummy_handler;
    c->read->handler = ngx_http_upstream_keepalive_close_handler;

    c->data = item;
    c->idle = 1;
#if (NGX_HTTP_V3)
    if (c->quic) {
        ngx_quic_client_set_ssl_data(c->quic->parent, NULL);
    }
#endif
    c->log = ngx_cycle->log;
    c->read->log = ngx_cycle->log;
    c->write->log = ngx_cycle->log;
    c->pool->log = ngx_cycle->log;

    item->socklen = pc->socklen;
    ngx_memcpy(&item->sockaddr, pc->sockaddr, pc->socklen);

    if (c->read->ready) {
        ngx_http_upstream_keepalive_close_handler(c->read);
    }
}


#if (NGX_HTTP_V3)

static ngx_inline ngx_int_t
ngx_http_upstream_keepalive_v3_gone(ngx_connection_t *c)
{
    ngx_http_v3_session_t  *h3c;

    if (!c->quic) {
        return 0;
    }

    h3c = ngx_http_v3_get_session(c);

    if (h3c == NULL || !h3c->goaway_recvd) {
        return 0;
    }

    return 1;
}

#endif


static ngx_int_t
ngx_http_upstream_keepalive_connection_stale(ngx_connection_t *c)
{
    int   n;
    char  buf[1];

    /*
     * Peek at the socket to detect data (for example, a GOAWAY frame)
     * or EOF that arrived while the connection was idle in the cache.
     */

    n = recv(c->fd, buf, 1, MSG_PEEK);

    if (n == -1 && ngx_socket_errno == NGX_EAGAIN) {
        return 0;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "keepalive connection is not reusable");

    return 1;
}


static void
ngx_http_upstream_keepalive_dummy_handler(ngx_event_t *ev)
{
    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, ev->log, 0,
                   "keepalive dummy handler");
}


static void
ngx_http_upstream_keepalive_close_handler(ngx_event_t *ev)
{
    ngx_http_upstream_keepalive_srv_conf_t  *conf;
    ngx_http_upstream_keepalive_cache_t     *item;

    int                n;
    char               buf[1];
    ngx_connection_t  *c;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, ev->log, 0,
                   "keepalive close handler");

    c = ev->data;

    if (c->close || c->read->timedout) {
        goto close;
    }

    n = recv(c->fd, buf, 1, MSG_PEEK);

    if (n == -1 && ngx_socket_errno == NGX_EAGAIN) {
        ev->ready = 0;

        if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
            goto close;
        }

        return;
    }

close:

    item = c->data;
    conf = item->conf;

    ngx_http_upstream_keepalive_close(c);

    ngx_queue_remove(&item->queue);
    ngx_queue_insert_head(&conf->free, &item->queue);

#if (NGX_API && NGX_HTTP_UPSTREAM_ZONE)
    if (item->rr_peers) {
        (void) ngx_atomic_fetch_add(&item->rr_peers->stats.keepalive, -1);
    }
#endif
}


static void
ngx_http_upstream_keepalive_close(ngx_connection_t *c)
{
#if (NGX_HTTP_V3)
    ngx_connection_t  *pc;

    if (c->quic) {
        pc = c->quic->parent;
        ngx_http_v3_upstream_close_request_stream(c, 1);
        ngx_http_v3_shutdown(pc);
        return;
    }
#endif

#if (NGX_HTTP_SSL)

    if (c->ssl) {
        c->ssl->no_wait_shutdown = 1;
        c->ssl->no_send_shutdown = 1;

        if (ngx_ssl_shutdown(c) == NGX_AGAIN) {
            c->ssl->handler = ngx_http_upstream_keepalive_close;
            return;
        }
    }

#endif

    ngx_destroy_pool(c->pool);
    ngx_close_connection(c);
}


static void *
ngx_http_upstream_keepalive_create_conf(ngx_conf_t *cf)
{
    ngx_http_upstream_keepalive_srv_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool,
                       sizeof(ngx_http_upstream_keepalive_srv_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    /*
     * set by ngx_pcalloc():
     *
     *     conf->original_init_upstream = NULL;
     *     conf->original_init_peer = NULL;
     *     conf->max_cached = 0;
     */

    conf->time = NGX_CONF_UNSET_MSEC;
    conf->timeout = NGX_CONF_UNSET_MSEC;
    conf->requests = NGX_CONF_UNSET_UINT;

    return conf;
}


static char *
ngx_http_upstream_keepalive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_upstream_srv_conf_t            *uscf;
    ngx_http_upstream_keepalive_srv_conf_t  *kcf = conf;

    ngx_int_t    n;
    ngx_str_t   *value;

    if (kcf->max_cached) {
        return "is duplicate";
    }

    /* read options */

    value = cf->args->elts;

    n = ngx_atoi(value[1].data, value[1].len);

    if (n == NGX_ERROR || n == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid value \"%V\" in \"%V\" directive",
                           &value[1], &cmd->name);
        return NGX_CONF_ERROR;
    }

    kcf->max_cached = n;

    /* init upstream handler */

    uscf = ngx_http_conf_get_module_srv_conf(cf, ngx_http_upstream_module);

    kcf->original_init_upstream = uscf->peer.init_upstream
                                  ? uscf->peer.init_upstream
                                  : ngx_http_upstream_init_round_robin;

    uscf->peer.init_upstream = ngx_http_upstream_init_keepalive;

    return NGX_CONF_OK;
}
