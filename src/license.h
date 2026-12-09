/*
 * Licence keys for the pqswitch command.
 *
 * A licence is a short text file signed with the vendor's ML-DSA-65 key:
 *
 *   -----BEGIN PQSWITCH LICENSE-----
 *   product: pq-switch
 *   id: INV-2026-001
 *   licensee: Example Ltd
 *   email: ops@example.com
 *   plan: standard
 *   issued: 2026-12-09
 *   expires: 2027-01-09
 *   -----SIGNATURE-----
 *   <base64 ML-DSA-65 signature over the lines between BEGIN and SIGNATURE>
 *   -----END PQSWITCH LICENSE-----
 *
 * The vendor's public key is built into the command (license/vendor-pub.pem).
 * A build without that file has no licence check.
 */
#ifndef PQSWITCH_LICENSE_H
#define PQSWITCH_LICENSE_H

#include <stddef.h>

#define LIC_FIELD_MAX 128

struct license {
    char id[LIC_FIELD_MAX];
    char licensee[LIC_FIELD_MAX];
    char email[LIC_FIELD_MAX];
    char plan[LIC_FIELD_MAX];
    char issued[LIC_FIELD_MAX];
    char expires[LIC_FIELD_MAX];
};

/* Result codes from license_check_file / license_find. */
#define LIC_OK          0
#define LIC_NONE        1   /* no licence file found */
#define LIC_BAD_FORMAT  2
#define LIC_BAD_SIG     3   /* not signed by the vendor key built into this command */
#define LIC_EXPIRED     4
#define LIC_NO_VENDOR   5   /* this build has no vendor key: licence checks are off */
#define LIC_IO          6

const char *license_strerror(int r);
/* 1 if this build checks licences. */
int license_enabled(void);
/* Checks one licence file. Fills *lic when the file parses, even if expired. */
int license_check_file(const char *path, struct license *lic);
/* Finds and checks the installed licence. *path_out (may be NULL) gets the file used. */
int license_find(struct license *lic, char *path_out, size_t path_len);
/* The per-user install location, ~/.config/pqswitch/license. */
int license_user_path(char *buf, size_t len);

/* pqswitch license status|install FILE [--system]|remove [--system] */
int cmd_license(int argc, char **argv);
/* Exits with code 3 and a how-to-buy message unless a valid licence is installed. */
void license_require(const char *feature);

#endif
