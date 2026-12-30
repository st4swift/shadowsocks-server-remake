#ifndef SS2022_SRV_TCP_RELAY_H
#define SS2022_SRV_TCP_RELAY_H

#include "config/config.h"
#include "crypto/crypto_2022.h"
#include "event/loop.h"

typedef struct ss_tcp_server ss_tcp_server_t;

ss_tcp_server_t *ss_tcp_server_start(ss_loop_t *loop, const ss_srv_config_t *cfg, char *err, size_t err_len);
ss_tcp_server_t *ss_tcp_server_start_with_salt_filter(ss_loop_t *loop, const ss_srv_config_t *cfg,
                                                      ss_salt_filter_t *shared_filter,
                                                      char *err, size_t err_len);
void ss_tcp_server_stop(ss_tcp_server_t *srv);

uint64_t ss_tcp_server_active_conns(const ss_tcp_server_t *srv);
uint64_t ss_tcp_server_total_conns(const ss_tcp_server_t *srv);
uint64_t ss_tcp_server_bytes_tx(const ss_tcp_server_t *srv);
uint64_t ss_tcp_server_bytes_rx(const ss_tcp_server_t *srv);

#endif /* SS2022_SRV_TCP_RELAY_H */
