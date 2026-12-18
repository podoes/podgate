# The NixOS lab for prova (lab "vm"): podgate and podgate-provider on `proxy`, a plain HTTP
# `backend`, and `acme`, a pebble ACME CA. The runner VM trusts the same CA.
{ pkgs, args }:
let
  bins = args.bins;
  ca = nodes: nodes.acme.test-support.acme.caCert;

  apps = pkgs.writeText "apps.yaml" ''
    apps:
      - id: app
        tls: {mode: acme}
        routers:
          - name: main
            match: {host: [app.e2e.test]}
            service: web
        services:
          - name: web
            type: loadbalancer
            servers:
              - url: http://backend:8080
        revisions:
          - {id: r1, state: serving, weight: 1}
  '';

  providerConfig = pkgs.writeText "provider.toml" ''
    admin_socket = "/run/podgate/admin.sock"
    debounce_ms = 100
    resync_secs = 5

    [[source]]
    kind = "file"
    name = "files"
    path = "/etc/podgate/apps.d"
    poll_ms = 500

    [acme]
    enabled = true
    mode = "broker"
    state_dir = "/var/lib/podgate-provider/acme"
    directory_url = "https://acme.test/dir"
    issuer_node = "proxy"
    contact = ["mailto:e2e@example.test"]
  '';

  # The binaries are built on the host or on a GitHub runner, so they may want a glibc this
  # system does not have at the usual path. nix-ld supplies it.
  nixLd = {
    NIX_LD = "/run/current-system/sw/share/nix-ld/lib/ld.so";
    NIX_LD_LIBRARY_PATH = "/run/current-system/sw/share/nix-ld/lib";
  };
in
{
  nodes = {
    proxy = { nodes, ... }: {
      programs.nix-ld.enable = true;
      security.pki.certificateFiles = [ (ca nodes) ];
      environment.etc."podgate/apps.d/app.yaml".source = apps;

      systemd.services.podgate = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];
        environment = nixLd // {
          PROXY_ADDR = "0.0.0.0:80";
          PROXY_TLS_ADDR = "0.0.0.0:443";
          ADMIN_SOCKET = "/run/podgate/admin.sock";
          NODE_NAME = "proxy";
          ACME_CA_FILE = "${ca nodes}";
          LOG_FORMAT = "json";
        };
        serviceConfig = {
          ExecStart = "${bins}/podgate";
          RuntimeDirectory = "podgate";
          RuntimeDirectoryPreserve = true;
          Restart = "on-failure";
        };
      };

      systemd.services.podgate-provider = {
        wantedBy = [ "multi-user.target" ];
        after = [ "podgate.service" ];
        requires = [ "podgate.service" ];
        environment = nixLd;
        serviceConfig = {
          ExecStart = "${bins}/podgate-provider run --config ${providerConfig}";
          StateDirectory = "podgate-provider";
          Restart = "on-failure";
        };
      };
    };

    backend = {
      systemd.services.backend = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 8080 --directory ${pkgs.writeTextDir "index.html" "podgate-e2e-backend\n"}";
      };
    };

    acme = { nodes, ... }: {
      imports = [ "${pkgs.path}/nixos/tests/common/acme/server" ];
      # pebble finds the application's host name through /etc/hosts.
      networking.hosts.${nodes.proxy.networking.primaryIPAddress} = [ "app.e2e.test" ];
    };
  };

  driver = { nodes, ... }: {
    security.pki.certificateFiles = [ (ca nodes) ];
    environment.etc."podgate-e2e/pebble-ca.pem".source = ca nodes;
  };
}
