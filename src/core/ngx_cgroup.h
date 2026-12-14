#ifndef _NGX_CGROUP_H_INCLUDED_
#define _NGX_CGROUP_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>

static ngx_int_t
ngx_cgroup_read_ll(const char *path, long long *val)
{
    FILE  *fp;
    char   buf[64];

    fp = fopen(path, "r");
    if (fp == NULL) {
        return NGX_ERROR;
    }

    if (fscanf(fp, "%63s", buf) != 1 || strcmp(buf, "max") == 0) {
        fclose(fp);
        return NGX_ERROR;
    }

    fclose(fp);
    *val = strtoll(buf, NULL, 10);

    return (*val > 0) ? NGX_OK : NGX_ERROR;
}

static ngx_int_t
ngx_cgroup_cpu_limit(ngx_int_t fallback)
{
    FILE       *fp;
    char        line[512], path[1060], p_path[1060];
    char       *nl, *c1, *c2, *ctrl, *cg;
    long long   quota, period, cpus;

    if (fallback <= 0) {
        fallback = 1;
    }

    fp = fopen("/proc/self/cgroup", "r");
    if (fp == NULL) {
        return fallback;
    }

    cpus = fallback;

    while (fgets(line, sizeof(line), fp) != NULL) {
        nl = strchr(line, '\n');
        if (nl != NULL) {
            *nl = '\0';
        }

        c1 = strchr(line, ':');
        if (c1 == NULL) {
            continue;
        }

        ctrl = c1 + 1;
        c2 = strchr(ctrl, ':');
        if (c2 == NULL) {
            continue;
        }

        *c2 = '\0';
        cg = c2 + 1;

        if (ctrl[0] == '\0' && cg[0] == '/') {
            if (strcmp(cg, "/") == 0) {
                snprintf(path, sizeof(path), "/sys/fs/cgroup/cpu.max");
            } else {
                snprintf(path, sizeof(path), "/sys/fs/cgroup%s/cpu.max", cg);
            }

            FILE *cfp = fopen(path, "r");
            if (cfp != NULL) {
                char qbuf[64];

                if (fscanf(cfp, "%63s %lld", qbuf, &period) == 2
                    && strcmp(qbuf, "max") != 0 && period > 0)
                {
                    quota = strtoll(qbuf, NULL, 10);
                    if (quota > 0) {
                        cpus = (quota + period - 1) / period;
                        fclose(cfp);
                        break;
                    }
                }
                fclose(cfp);
            }

        } else if (strstr(ctrl, "cpu") != NULL && cg[0] == '/') {
            snprintf(path, sizeof(path),
                     "/sys/fs/cgroup/%s%s/cpu.cfs_quota_us", ctrl, cg);
            snprintf(p_path, sizeof(p_path),
                     "/sys/fs/cgroup/%s%s/cpu.cfs_period_us", ctrl, cg);

            if (ngx_cgroup_read_ll(path, &quota) == NGX_OK
                && ngx_cgroup_read_ll(p_path, &period) == NGX_OK)
            {
                cpus = (quota + period - 1) / period;
                break;
            }
        }
    }

    fclose(fp);

    if (cpus < 1) {
        cpus = 1;
    }

    if (cpus > fallback) {
        cpus = fallback;
    }

    return (ngx_int_t) cpus;
}

#endif /* _NGX_CGROUP_H_INCLUDED_ */
