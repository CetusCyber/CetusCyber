/**
 * CA lifecycle leak test (F-2 regression) — must pass with zero leaks under ASan+LSan
 * Covers: init (all 3 CA types), issue/verify/revoke/free cycle, NULL robustness
 * Build: clang -fsanitize=address -fno-omit-frame-pointer -Iinclude -o test_ca_lifecycle \
 *        tests/test_ca_lifecycle.c lib/libcetuspqccore.a -loqs -lcrypto
 */
#include "cetuspqcca.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    int fails = 0;
    const char *names[] = {"HYBRID", "CLASSICAL", "PQC"};
    cetus_ca_type_t types[] = {CETUS_CA_TYPE_HYBRID, CETUS_CA_TYPE_CLASSICAL, CETUS_CA_TYPE_PQC};

    for (int t = 0; t < 3; t++) {
        cetus_ca_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.type = types[t];
        cfg.pqc_sig_alg = "ML-DSA-65";
        cfg.classical_sig_alg = "Ed25519";
        cfg.validity_days = 30;

        cetus_ca_t *ca = NULL;
        int rc = cetus_ca_init(&cfg, &ca);
        if (rc != 0 || !ca) {
            printf("FAIL[%s]: init rc=%d\n", names[t], rc);
            fails++;
            continue;
        }

        void *cert = NULL;
        rc = cetus_ca_issue_cert(ca, "test-cn", "CetusTest", 30, &cert);
        if (rc != 0 || !cert) {
            printf("FAIL[%s]: issue rc=%d\n", names[t], rc);
            fails++;
            cetus_ca_free(ca);
            continue;
        }

        if (cetus_ca_verify_cert(ca, cert) != 0) {
            printf("FAIL[%s]: verify fresh\n", names[t]);
            fails++;
        }

        /* revoked cert must FAIL */
        if (cetus_ca_revoke_cert(ca, 2) != 0) {   /* serial 2 = first issued */
            printf("FAIL[%s]: revoke\n", names[t]);
            fails++;
        } else if (cetus_ca_verify_cert(ca, cert) == 0) {
            printf("FAIL[%s]: revoked verify passed\n", names[t]);
            fails++;
        }

        if (cetus_ca_free_cert(cert) != 0) {
            printf("FAIL[%s]: free_cert\n", names[t]);
            fails++;
        }

        if (cetus_ca_free(ca) != 0) {
            printf("FAIL[%s]: ca_free\n", names[t]);
            fails++;
        }
    }

    /* NULL robustness — no crashes */
    (void)cetus_ca_free(NULL);
    (void)cetus_ca_free_cert(NULL);
    (void)cetus_ca_issue_cert(NULL, "x", "y", 30, NULL);
    (void)cetus_ca_verify_cert(NULL, NULL);

    printf(fails ? "CA-LIFECYCLE: %d FAILURES\n" : "CA-LIFECYCLE: ALL PASS\n", fails);
    return fails ? 1 : 0;
}