from antiartex.install import find_access_log, nginx_include_line, DEFAULT_LOG

DUMP = """
http {
    log_format  combined  '$remote_addr - $remote_user [$time_local] ...';
    server {
        access_log  /var/log/nginx/example.access.log  combined;
    }
    server {
        access_log off;
    }
}
"""


def test_find_access_log_reads_the_first_real_path_from_nginx_dump():
    assert find_access_log(DUMP) == "/var/log/nginx/example.access.log"


def test_find_access_log_ignores_off_and_falls_back_to_default():
    assert find_access_log("access_log off;\naccess_log  off ;") == DEFAULT_LOG


def test_find_access_log_handles_empty_dump():
    assert find_access_log("") == DEFAULT_LOG


def test_find_access_log_skips_non_file_targets():
    # syslog: and $variable targets are not tailable files; fall through to a
    # real path, else the default.
    dump = ("access_log syslog:server=10.0.0.1 combined;\n"
            "access_log $loggable /var/log/nginx/real.log;\n"
            "access_log  /var/log/nginx/real.log  main;")
    assert find_access_log(dump) == "/var/log/nginx/real.log"
    assert find_access_log("access_log syslog:server=x;") == DEFAULT_LOG


def test_nginx_include_line_points_at_the_block_file():
    line = nginx_include_line("/etc/nginx/antiartex-deny.conf")
    assert line.strip() == "include /etc/nginx/antiartex-deny.conf;"
