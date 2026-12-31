# authentik on the DC's host, wired to the DC: nixosModules.authentik.
#
# The module runs nothing itself. authentik is nix-community/authentik-nix's services.authentik,
# which the host imports and enables beside this module. This module adds a blueprint and the
# files the blueprint reads:
#
#   - an LDAP source, which syncs the declared users (usersOu, with a uidNumber) and the declared
#     groups (CN=Users, with a gidNumber) over LDAPS, as authentik.bindAccount. A disabled account
#     is synced as an inactive user. No password is synced;
#   - a Kerberos source for SPNEGO sign-in only (no sync: Samba serves no kadmin), with the keytab
#     the DC exports for HTTP/<authentik.hostName>. A principal is linked to the synced user of the
#     same name, and an unknown one is refused (no enrollment flow);
#   - a sign-in flow: Kerberos, a passkey (WebAuthn, with user verification), or a password for
#     local authentik accounts such as akadmin. A passkey alone signs a user in;
#   - a passkey setup flow, for a user to add a discoverable passkey after a Kerberos sign-in;
#   - an OpenID Connect provider and application for each of oidcApplications, which apps sign
#     their users in through. The client id is the application's name, and the scopes are openid,
#     email, profile (which carries the user's groups) and offline_access (unless offlineAccess
#     is off). The email scope says a synced user's address is verified. An expression policy bound to each application lets in the members of its
#     allowGroups, or everyone when it names none.
#
# The secrets reach authentik through systemd's LoadCredential, never through the store: the
# keytab to the server (which answers SPNEGO), and the bind password and the LDAPS CA to the worker
# (which applies blueprints). Both are root-owned files that systemd copies for the unit.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  server = config.services.samba-dc.server;
  cfg = config.services.samba-dc.authentik;

  realm = lib.toUpper server.domain.realm;
  baseDn = lib.concatMapStringsSep "," (part: "DC=${lib.toLower part}") (
    lib.splitString "." server.domain.realm
  );
  # usersOu without the base DN, as the LDAP source's additional user DN takes it (OU=Staff).
  usersContainer = lib.removeSuffix "," (
    lib.removeSuffix (lib.toLower baseDn) (lib.toLower server.domain.usersOu)
  );

  # The paths systemd gives each unit's credentials. The blueprint reads the worker's, and the
  # Kerberos source names the server's, because the server answers SPNEGO.
  workerCredentials = "/run/credentials/authentik-worker.service";
  keytabCredential = "/run/credentials/authentik.service/samba-dc-http.keytab";

  ldapCaEntry = lib.optionalString (cfg.ldap.caFile != null) ''
    - model: authentik_crypto.certificatekeypair
      id: ldap-ca
      identifiers:
        name: nixos-samba-dc LDAPS CA
      attrs:
        certificate_data: !File ${workerCredentials}/samba-dc-ldap-ca.pem
  '';
  # With domain.upnSuffix, a user's authentik username is the UPN, <login>@<suffix>: the LDAP
  # sync takes it from userPrincipalName, and the Kerberos source turns the ticket's principal
  # into the same name, so SPNEGO still links to the synced user. A ticket asked for by the
  # enterprise name (kinit -E login@suffix) may carry login\@suffix@REALM; both forms give the
  # same username.
  upnSuffix = server.domain.upnSuffix;
  upnMappingEntries = lib.optionalString (upnSuffix != null) ''
    - model: authentik_sources_ldap.ldapsourcepropertymapping
      id: ldap-upn-username
      identifiers:
        name: "nixos-samba-dc: the UPN is the username"
      attrs:
        expression: |
          value = ldap.get("userPrincipalName")
          if isinstance(value, (list, tuple)):
              value = value[0] if value else None
          if not value:
              return {}
          return {"username": str(value).lower()}
    - model: authentik_sources_kerberos.kerberossourcepropertymapping
      id: kerberos-upn-username
      identifiers:
        name: "nixos-samba-dc: the principal's UPN is the username"
      attrs:
        expression: |
          localpart, _ = principal.rsplit("@", 1)
          login = localpart.replace("\\@", "@").split("@", 1)[0]
          return {"username": f"{login.lower()}@${upnSuffix}"}
  '';
  ldapUpnMapping = lib.optionalString (upnSuffix != null) "- !KeyOf ldap-upn-username";
  kerberosUpnMapping = lib.optionalString (upnSuffix != null) "- !KeyOf kerberos-upn-username";
  ldapPeerCertificate = lib.optionalString (cfg.ldap.caFile != null) ''
    peer_certificate: !KeyOf ldap-ca
  '';

  # A confidential application's secret reaches the worker as this credential.
  oidcCredential = id: "samba-dc-oidc-${id}";
  confidentialApps = lib.filterAttrs (_: app: app.secretFile != null) cfg.oidcApplications;

  # authentik's own email scope says every address is unverified, and an application that takes
  # that at its word (Vaultwarden) refuses the sign-in. A user the LDAP source synced has the
  # address the directory declares, which the user cannot change; any other is still unverified.
  emailMappingEntry = lib.optionalString (cfg.oidcApplications != { }) ''
    - model: authentik_providers_oauth2.scopemapping
      id: oidc-email
      identifiers:
        name: "nixos-samba-dc: email, verified for a directory user"
      attrs:
        scope_name: email
        description: Email address
        expression: |
          return {
              "email": request.user.email,
              "email_verified": bool(request.user.email) and "ldap_uniq" in request.user.attributes,
          }
  '';
  scopeMapping =
    scope:
    if scope == "email" then
      "!KeyOf oidc-email"
    else
      "!Find [authentik_providers_oauth2.scopemapping, [managed, goauthentik.io/providers/oauth2/scope-${scope}]]";

  # authentik refuses a grant type the provider does not list, and lists none by default. Built
  # from lines with their indentation spelled out: the YAML nests by it.
  oidcEntry =
    id: app:
    lib.concatMapStrings (line: line + "\n") (
      [
        "- model: authentik_providers_oauth2.oauth2provider"
        "  id: oidc-${id}"
        "  identifiers:"
        "    name: ${builtins.toJSON "nixos-samba-dc: ${id}"}"
        "  attrs:"
        "    authorization_flow: !Find [authentik_flows.flow, [slug, default-provider-authorization-implicit-consent]]"
        "    invalidation_flow: !Find [authentik_flows.flow, [slug, default-provider-invalidation-flow]]"
        "    client_type: ${if app.secretFile == null then "public" else "confidential"}"
        "    client_id: ${builtins.toJSON id}"
      ]
      ++ lib.optional (
        app.secretFile != null
      ) "    client_secret: !File ${workerCredentials}/${oidcCredential id}"
      ++ [
        "    grant_types:"
        "      - authorization_code"
      ]
      ++ lib.optional app.offlineAccess "      - refresh_token"
      ++ [
        "    include_claims_in_id_token: true"
        "    issuer_mode: per_provider"
        "    signing_key: !Find [authentik_crypto.certificatekeypair, [name, authentik Self-signed Certificate]]"
        "    property_mappings:"
      ]
      ++ map (scope: "      - ${scopeMapping scope}") (
        [
          "openid"
          "email"
          "profile"
        ]
        ++ lib.optional app.offlineAccess "offline_access"
      )
      ++ [ "    redirect_uris:" ]
      ++ lib.concatMap (url: [
        "      - matching_mode: strict"
        "        redirect_uri_type: authorization"
        "        url: ${builtins.toJSON url}"
      ]) app.redirectUris
      ++ [
        "- model: authentik_core.application"
        "  id: app-${id}"
        "  identifiers:"
        "    slug: ${builtins.toJSON id}"
        "  attrs:"
        "    name: ${builtins.toJSON (if app.name != null then app.name else id)}"
        "    provider: !KeyOf oidc-${id}"
        # Who may use the application. The policy names the groups rather than binding them, so
        # it applies before the LDAP source has synced them. It is written with no groups too
        # (it then passes everyone), so emptying allowGroups opens the application again.
        "- model: authentik_policies_expression.expressionpolicy"
        "  id: access-${id}"
        "  identifiers:"
        "    name: ${builtins.toJSON "nixos-samba-dc: ${id} access"}"
        "  attrs:"
        "    expression: |"
      ]
      ++ (
        if app.allowGroups == [ ] then
          [ "      return True" ]
        else
          [
            "      for name in ${builtins.toJSON app.allowGroups}:"
            "          if ak_is_group_member(request.user, name=name):"
            "              return True"
            "      return False"
          ]
      )
      ++ [
        "- model: authentik_policies.policybinding"
        "  identifiers:"
        "    order: 0"
        "    policy: !KeyOf access-${id}"
        "    target: !KeyOf app-${id}"
      ]
    );
  oidcEntries = lib.concatStrings (lib.mapAttrsToList oidcEntry cfg.oidcApplications);
  oidcRequirements = lib.optionalString (cfg.oidcApplications != { }) ''
    - model: authentik_blueprints.metaapplyblueprint
      attrs:
        identifiers:
          name: System - OAuth2 Provider - Scopes
        required: true
    - model: authentik_blueprints.metaapplyblueprint
      attrs:
        identifiers:
          name: Default - Provider authorization flow (implicit consent)
        required: true
    - model: authentik_blueprints.metaapplyblueprint
      attrs:
        identifiers:
          name: Default - Provider invalidation flow
        required: true
  '';

  brandEntry = lib.optionalString cfg.setDefaultFlow ''
    # The default brand signs in with this flow. Updated only when it exists.
    - model: authentik_brands.brand
      identifiers:
        domain: authentik-default
      conditions:
        - !Find [authentik_brands.brand, [domain, authentik-default]]
      attrs:
        flow_authentication: !KeyOf flow
  '';

  # The names authentik stores (the blueprint's name and directory, and the names its entries match
  # on) keep the old repository name, nixos-samba-dc: a new name would add second copies beside the
  # objects on a running authentik, and a second OIDC provider with the same client_id fails.
  blueprint = pkgs.writeText "samba-nix.yaml" ''
    # Written by samba-nix (modules/authentik.nix). Edits in authentik are overwritten.
    version: 1
    metadata:
      name: nixos-samba-dc - Samba AD sign-in
      labels:
        blueprints.goauthentik.io/description: LDAP and Kerberos sources for the Samba DC, and passkey sign-in
    entries:
    # What the entries below find must exist first.
    - model: authentik_blueprints.metaapplyblueprint
      attrs:
        identifiers:
          name: System - LDAP Source - Mappings
        required: true
    - model: authentik_blueprints.metaapplyblueprint
      attrs:
        identifiers:
          name: System - Kerberos Source - Mappings
        required: true
    - model: authentik_blueprints.metaapplyblueprint
      attrs:
        identifiers:
          name: Default - Authentication flow
        required: true
    - model: authentik_blueprints.metaapplyblueprint
      attrs:
        identifiers:
          name: Default - Source authentication flow
        required: true
    - model: authentik_blueprints.metaapplyblueprint
      attrs:
        identifiers:
          name: Default - Brand
        required: false
    ${lib.removeSuffix "\n" oidcRequirements}

    ${lib.removeSuffix "\n" ldapCaEntry}
    # A disabled account (userAccountControl bit 2) is an inactive user.
    - model: authentik_sources_ldap.ldapsourcepropertymapping
      id: ldap-active
      identifiers:
        name: "nixos-samba-dc: active unless disabled"
      attrs:
        expression: |
          value = ldap.get("userAccountControl")
          if isinstance(value, (list, tuple)):
              value = value[0] if value else 0
          return {"is_active": not (int(value or 0) & 2)}
    ${lib.removeSuffix "\n" upnMappingEntries}
    ${lib.removeSuffix "\n" emailMappingEntry}

    - model: authentik_sources_ldap.ldapsource
      id: ldap
      identifiers:
        slug: samba-dc-ldap
      attrs:
        name: Samba AD (LDAP)
        enabled: true
        server_uri: ${cfg.ldap.uri}
        ${lib.removeSuffix "\n" ldapPeerCertificate}
        sni: false
        start_tls: false
        bind_cn: CN=${server.authentik.bindAccount},CN=Users,${baseDn}
        bind_password: !File ${workerCredentials}/samba-dc-bind-password
        base_dn: ${baseDn}
        additional_user_dn: ${usersContainer}
        additional_group_dn: CN=Users
        user_object_filter: "(&(objectClass=user)(objectCategory=person)(uidNumber=*))"
        group_object_filter: "(&(objectClass=group)(gidNumber=*))"
        group_membership_field: member
        user_membership_attribute: distinguishedName
        object_uniqueness_field: objectSid
        sync_users: true
        sync_users_password: false
        sync_groups: true
        password_login_update_internal_password: false
        user_property_mappings:
          - !Find [authentik_sources_ldap.ldapsourcepropertymapping, [managed, goauthentik.io/sources/ldap/default-name]]
          - !Find [authentik_sources_ldap.ldapsourcepropertymapping, [managed, goauthentik.io/sources/ldap/default-mail]]
          - !Find [authentik_sources_ldap.ldapsourcepropertymapping, [managed, goauthentik.io/sources/ldap/ms-samaccountname]]
          - !Find [authentik_sources_ldap.ldapsourcepropertymapping, [managed, goauthentik.io/sources/ldap/ms-userprincipalname]]
          - !KeyOf ldap-active
          ${ldapUpnMapping}
        group_property_mappings:
          - !Find [authentik_sources_ldap.ldapsourcepropertymapping, [managed, goauthentik.io/sources/ldap/default-name]]

    # SPNEGO only. A principal links to the synced user of the same name; with no enrollment
    # flow, a principal with no such user is refused.
    - model: authentik_sources_kerberos.kerberossource
      id: kerberos
      identifiers:
        slug: samba-dc-kerberos
      attrs:
        name: Samba AD (Kerberos)
        enabled: true
        realm: ${realm}
        krb5_conf: |
          [libdefaults]
            default_realm = ${realm}
            dns_lookup_kdc = false
            dns_lookup_realm = false
          [realms]
            ${realm} = {
              kdc = ${server.hostIp}
            }
        sync_users: false
        sync_users_password: false
        spnego_keytab: FILE:${keytabCredential}
        spnego_server_name: ""
        password_login_update_internal_password: false
        user_matching_mode: username_link
        authentication_flow: !Find [authentik_flows.flow, [slug, default-source-authentication]]
        enrollment_flow: null
        user_property_mappings:
          - !Find [authentik_sources_kerberos.kerberossourcepropertymapping, [managed, goauthentik.io/sources/kerberos/user/default/ignore-other-realms]]
          - !Find [authentik_sources_kerberos.kerberossourcepropertymapping, [managed, goauthentik.io/sources/kerberos/user/default/ignore-system-principals]]
          ${kerberosUpnMapping}

    # Passkey setup: a discoverable credential with user verification, so a passkey alone is a
    # sign-in. Offered under the user's MFA devices.
    - model: authentik_flows.flow
      id: passkey-setup-flow
      identifiers:
        slug: samba-dc-passkey-setup
      attrs:
        name: Set up a passkey
        title: Set up a passkey
        designation: stage_configuration
        authentication: require_authenticated
    - model: authentik_stages_authenticator_webauthn.authenticatorwebauthnstage
      id: passkey-setup
      identifiers:
        name: samba-dc-passkey-setup
      attrs:
        configure_flow: !KeyOf passkey-setup-flow
        friendly_name: Passkey
        resident_key_requirement: required
        user_verification: required
    - model: authentik_flows.flowstagebinding
      identifiers:
        order: 0
        stage: !KeyOf passkey-setup
        target: !KeyOf passkey-setup-flow

    # Sign-in: Kerberos (the source button), a passkey (offered by the browser), or a password
    # for local accounts. A passkey skips the password and MFA stages.
    - model: authentik_stages_authenticator_validate.authenticatorvalidatestage
      id: passkey-validate
      identifiers:
        name: samba-dc-passkey-validation
      attrs:
        device_classes:
          - webauthn
        not_configured_action: deny
        webauthn_user_verification: required
    - model: authentik_stages_identification.identificationstage
      id: identification
      identifiers:
        name: samba-dc-identification
      attrs:
        user_fields:
          - username
          - email
        password_stage: null
        sources:
          - !KeyOf kerberos
        show_source_labels: true
        webauthn_stage: !KeyOf passkey-validate
    - model: authentik_flows.flow
      id: flow
      identifiers:
        slug: samba-dc-authentication
      attrs:
        name: Sign in
        title: Sign in
        designation: authentication
        authentication: none
    - model: authentik_flows.flowstagebinding
      identifiers:
        order: 10
        stage: !KeyOf identification
        target: !KeyOf flow
    - model: authentik_flows.flowstagebinding
      id: password-binding
      identifiers:
        order: 20
        stage: !Find [authentik_stages_password.passwordstage, [name, default-authentication-password]]
        target: !KeyOf flow
      attrs:
        re_evaluate_policies: true
    - model: authentik_flows.flowstagebinding
      id: mfa-binding
      identifiers:
        order: 30
        stage: !Find [authentik_stages_authenticator_validate.authenticatorvalidatestage, [name, default-authentication-mfa-validation]]
        target: !KeyOf flow
      attrs:
        re_evaluate_policies: true
    - model: authentik_flows.flowstagebinding
      identifiers:
        order: 100
        stage: !Find [authentik_stages_user_login.userloginstage, [name, default-authentication-login]]
        target: !KeyOf flow
    - model: authentik_policies_expression.expressionpolicy
      id: password-needed
      identifiers:
        name: samba-dc-authentication-password-needed
      attrs:
        expression: |
          flow_plan = request.context.get("flow_plan")
          if not flow_plan:
              return True
          if flow_plan.context.get("auth_method") == "auth_webauthn_pwl":
              return False
          return not hasattr(flow_plan.context.get("pending_user"), "backend")
    - model: authentik_policies_expression.expressionpolicy
      id: mfa-needed
      identifiers:
        name: samba-dc-authentication-mfa-needed
      attrs:
        expression: |
          flow_plan = request.context.get("flow_plan")
          if not flow_plan:
              return True
          return flow_plan.context.get("auth_method") != "auth_webauthn_pwl"
    - model: authentik_policies.policybinding
      identifiers:
        order: 10
        policy: !KeyOf password-needed
        target: !KeyOf password-binding
      attrs:
        failure_result: true
    - model: authentik_policies.policybinding
      identifiers:
        order: 10
        policy: !KeyOf mfa-needed
        target: !KeyOf mfa-binding
      attrs:
        failure_result: true
    ${lib.removeSuffix "\n" brandEntry}
    ${lib.removeSuffix "\n" oidcEntries}
  '';

  # authentik reads one blueprint directory. Its own blueprints stay, and this one is added.
  blueprints = pkgs.runCommand "authentik-blueprints-samba-nix" { } ''
    cp -rL --no-preserve=mode ${config.services.authentik.authentikComponents.staticWorkdirDeps}/blueprints $out
    mkdir -p $out/nixos-samba-dc
    cp ${blueprint} $out/nixos-samba-dc/samba-dc.yaml
  '';
in
{
  config = lib.mkIf (server.enable && server.authentik.enable) {
    assertions = [
      {
        assertion = config.services.authentik.enable;
        message = "nixosModules.authentik needs services.authentik.enable (nix-community/authentik-nix) on the DC's host";
      }
      {
        # The LDAP library matches the certificate's DNS names only, never an IP address.
        assertion =
          cfg.ldap.caFile == null || builtins.match "ldaps://[0-9.]+(:[0-9]+)?/?" cfg.ldap.uri == null;
        message = "services.samba-dc.authentik.ldap.caFile needs ldap.uri to name the DC by a DNS name in its certificate, not by an address";
      }
      {
        assertion = cfg.ldap.caFile == null || !lib.hasPrefix "/nix/store/" cfg.ldap.caFile;
        message = "services.samba-dc.authentik.ldap.caFile must be a file outside the Nix store";
      }
      {
        assertion = lib.all (app: !lib.hasPrefix "/nix/store/" app.secretFile) (
          lib.attrValues confidentialApps
        );
        message = "services.samba-dc.authentik.oidcApplications.<name>.secretFile must be a file outside the Nix store";
      }
      {
        assertion = lib.all (app: app.redirectUris != [ ]) (lib.attrValues cfg.oidcApplications);
        message = "services.samba-dc.authentik.oidcApplications.<name>.redirectUris needs at least one URI";
      }
      {
        # The LDAP source syncs the declared groups (those with a gidNumber) and no others.
        assertion = lib.all (app: lib.all (group: lib.hasAttr group server.groups) app.allowGroups) (
          lib.attrValues cfg.oidcApplications
        );
        message = "services.samba-dc.authentik.oidcApplications.<name>.allowGroups must name groups declared in services.samba-dc.server.groups, which the LDAP source syncs";
      }
    ];

    services.authentik.settings = {
      blueprints_dir = "${blueprints}";
      # The worker watches this directory for certificates to import, and logs a critical error at
      # every start when it is not there. authentik's own default is its container image's /certs.
      # Nothing here uses it, so it is an empty one; authentik-nix's nginx.enableACME sets its own.
      cert_discovery_dir = lib.mkDefault "${pkgs.emptyDirectory}";
      # authentik 2026.11 does not start without a base URL. It takes this one only while its
      # own setting is empty, so one saved in System > Settings stays. hostName is null only when
      # the DC module's assertion fails, which must be what the evaluation reports.
      web.base_url = lib.mkIf (server.authentik.hostName != null) (
        lib.mkDefault "https://${server.authentik.hostName}"
      );
    };

    systemd.services = {
      # The keytab exists once samba-dc-configure has run.
      authentik = {
        after = [ "samba-dc-configure.service" ];
        serviceConfig.LoadCredential = [ "samba-dc-http.keytab:${server.authentik.keytabFile}" ];
        wants = [ "samba-dc-configure.service" ];
      };
      authentik-worker = {
        after = [ "samba-dc-configure.service" ];
        serviceConfig.LoadCredential = [
          "samba-dc-bind-password:${server.authentik.bindPasswordFile}"
        ]
        ++ lib.optional (cfg.ldap.caFile != null) "samba-dc-ldap-ca.pem:${cfg.ldap.caFile}"
        ++ lib.mapAttrsToList (id: app: "${oidcCredential id}:${app.secretFile}") confidentialApps;
        wants = [ "samba-dc-configure.service" ];
      };
    };
  };

  options.services.samba-dc.authentik = {
    ldap = {
      caFile = lib.mkOption {
        default = null;
        description = "A PEM CA certificate that authentik checks the DC's LDAPS certificate against. ldap.uri must then name the DC by a DNS name that the certificate carries: the check does not match IP addresses. Null: authentik does not check the certificate, which leaves the connection unauthenticated, though it stays on this host's own address.";
        type = lib.types.nullOr lib.types.str;
      };
      uri = lib.mkOption {
        default = "ldaps://${server.hostIp}";
        defaultText = lib.literalExpression ''"ldaps://''${services.samba-dc.server.hostIp}"'';
        description = "The DC's LDAPS URI for the LDAP source. Samba refuses a simple bind without TLS.";
        type = lib.types.strMatching "ldaps://[^[:space:]]+";
      };
    };
    oidcApplications = lib.mkOption {
      default = { };
      description = "OpenID Connect applications that sign their users in through authentik, by client id. Each gets an OAuth2 provider (authorization code with PKCE allowed, refresh tokens unless offlineAccess is off, groups in the profile scope) and an application of the same slug, open to every user unless allowGroups names groups. A user signed in to authentik (over Kerberos, for example) signs in to each application they may use with no further prompt.";
      example = lib.literalExpression ''
        {
          grafana = {
            name = "Grafana";
            redirectUris = [ "https://grafana.example.com/login/generic_oauth" ];
            secretFile = "/run/secrets/grafana-oidc";
          };
        }
      '';
      type = lib.types.attrsOf (
        lib.types.submodule {
          options = {
            allowGroups = lib.mkOption {
              default = [ ];
              description = "The directory groups whose members may use the application, from services.samba-dc.server.groups. A user in none of them is refused at authorization and gets no code. Empty: every user.";
              example = [ "staff" ];
              type = lib.types.listOf lib.types.str;
            };
            name = lib.mkOption {
              default = null;
              description = "The application's display name. Null: the client id.";
              type = lib.types.nullOr lib.types.str;
            };
            offlineAccess = lib.mkOption {
              default = true;
              description = "Offer refresh tokens (the offline_access scope and the refresh_token grant). A refresh token keeps the application's session going with no new sign-in, past the authentik session and the Kerberos ticket. Off: the application signs the user in again when its access token expires.";
              type = lib.types.bool;
            };
            redirectUris = lib.mkOption {
              description = "The redirect URIs the client may use, compared exactly.";
              type = lib.types.listOf lib.types.str;
            };
            secretFile = lib.mkOption {
              default = null;
              description = "A file holding the client secret, outside the Nix store, read by authentik's worker. Null: a public client (PKCE, no secret), such as a single-page app or a CLI.";
              type = lib.types.nullOr lib.types.str;
            };
          };
        }
      );
    };
    setDefaultFlow = lib.mkOption {
      default = true;
      description = "Make the sign-in flow (Kerberos, passkey, or a password for local accounts) the default brand's authentication flow. Off: the flow samba-dc-authentication exists, and a brand uses it only when set to.";
      type = lib.types.bool;
    };
  };
}
