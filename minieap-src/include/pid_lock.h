#ifndef MINIEAP_PID_LOCK_H
#define MINIEAP_PID_LOCK_H

#include "minieap_common.h"

RESULT pid_lock_init(const char* pidfile);
RESULT pid_lock_lock(void);
RESULT pid_lock_save_pid(void);
RESULT pid_lock_destroy(void);

/*
 * Mark/clear a companion "<pidfile>.online" marker file.
 * Written only once EAP_SUCCESS is actually reached, cleared as soon as
 * we are no longer sure we are online (offline detected, or process exiting).
 * Lets outside supervisors (e.g. the menu bar app) tell "process alive"
 * apart from "actually authenticated", instead of just checking the PID.
 */
RESULT pid_lock_mark_online(void);
void pid_lock_clear_online(void);

/*
 * Requests from the (unprivileged) owner of the pidfile's directory, passed as
 * empty "<pidfile><suffix>" files, so the menu bar app can stop or re-auth us
 * without another administrator prompt. Taking a request removes the file.
 */
#define PID_LOCK_REQUEST_STOP ".stop"
#define PID_LOCK_REQUEST_REAUTH ".reauth"
#define PID_LOCK_REQUEST_REAUTH_DHCP ".reauth-dhcp"
int pid_lock_take_request(const char* suffix);
int pid_lock_request_pending(const char* suffix);
int pid_lock_write_request(const char* suffix);

#endif