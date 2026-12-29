# The whole service with real identities and grants, from headscale's test kit.
# Headscale has neither posture attributes nor srcPosture, so the attribute
# calls go to a fake Tailscale API, and no grant waits for one. See the todo in
# README.md.
{
  module,
  fake,
  testkit,
  testkitPeer,
}:
{
  name = "tsjit";

  nodes = {
    # The control plane, and the device of a person.
    person =
      { lib, ... }:
      {
        imports = [
          testkit
          testkitPeer
        ];
        virtualisation.memorySize = 512;
        networking.firewall.allowedTCPPorts = [ 8080 ];
        systemd.services.fake-tailscale = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            DynamicUser = true;
            ExecStart = "${lib.getExe' fake "tsjit-fake"} tailscale --listen :8080";
          };
        };
      };

    agent = {
      imports = [ testkitPeer ];
      virtualisation.memorySize = 512;
    };

    server =
      { lib, ... }:
      {
        imports = [ module ];

        services.tsjit = {
          enable = true;
          baseUrl = "http://tsjit";
          tailscaleClientId = "test";
          tailscaleClientSecretFile = "/root/secret";
          discordWebhookFile = "/root/webhook";
          authKeyFile = "/root/tskey";
          environment = {
            TSJIT_CONTROL_URL = "http://person";
            TSJIT_TAILSCALE_API_URL = "http://person:8080";
            # Headscale issues no certificates.
            TSJIT_API_PLAIN = "true";
          };
        };
        # The test makes the key first.
        systemd.services.tsjit.wantedBy = lib.mkForce [ ];

        # Without CAP_NET_ADMIN tsnet sends from the interface of the default
        # route, and the driver's own network would be that.
        networking.useDHCP = false;
        networking.interfaces.eth0.useDHCP = lib.mkForce false;
        networking.defaultGateway = {
          address = "192.168.1.254";
          interface = "eth1";
        };
        virtualisation.memorySize = 512;
      };
  };

  testScript = builtins.readFile ./service.py;
}
