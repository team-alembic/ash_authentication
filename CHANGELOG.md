<!--
SPDX-FileCopyrightText: 2022 Alembic Pty Ltd

SPDX-License-Identifier: MIT
-->

# Change Log

All notable changes to this project will be documented in this file.
See [Conventional Commits](Https://conventionalcommits.org) for commit guidelines.

<!-- changelog -->

## [v5.0.0-rc.23](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.22...v5.0.0-rc.23) (2027-01-02)




### Improvements:

* Update argon2_elixir ranges, allow ~> 5.0 (#1286) by Herman verschooten

* Update bcrypt_elixir ranges, allow ~> 4.0 (#1283) by Matt Savoia

### Bug Fixes:

* [security] totp: use up a code when it is verified ([CVE-2027-26098](https://cna.erlef.org/cves/CVE-2027-26098.html), [GHSA-rf94-h6qf-qhg5](https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-rf94-h6qf-qhg5)) by Paul Schoenfelder

* [security] confirmation: confirm only the values a token was issued for when updates are not inhibited ([CVE-2027-21431](https://cna.erlef.org/cves/CVE-2027-21431.html), [GHSA-56q8-fwf2-2fvw](https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-56q8-fwf2-2fvw)) by Paul Schoenfelder

* [security] audit_log: count failed attempts by a case-insensitive identity in any letter case ([CVE-2027-26275](https://cna.erlef.org/cves/CVE-2027-26275.html), [GHSA-p3f8-2fxv-xc7q](https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-p3f8-2fxv-xc7q)) by Paul Schoenfelder

* [security] magic_link: issue the link for the user when the request finds one ([CVE-2027-22098](https://cna.erlef.org/cves/CVE-2027-22098.html), [GHSA-96rf-x584-6955](https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-96rf-x584-6955)) by Paul Schoenfelder

* plug: skip resources without a token resource in revoke_session_tokens/3 (#1282) by Shahryar Tavakkoli

## [v5.0.0-rc.22](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.21...v5.0.0-rc.22) (2026-12-10)




### Bug Fixes:

* [security] audit_log: don't drop a batch of events because one can't be stored ([CVE-2026-143876](https://cna.erlef.org/cves/CVE-2026-143876.html), [GHSA-7pf8-qvv7-crw7](https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-7pf8-qvv7-crw7)) by Zach Daniel

* audit_log: store tenant identifier based on to_tenant implementation (#1279) by twoodruff01

* keep the session when a data layer error stops it from being checked (#1277) by Zach Daniel

* oauth2: keep a full redirect_uri that ends in a trailing slash by agustin2606

* log_out_everywhere: keep the caller's context in the revocation (#1274) by Jere & CO

## [v5.0.0-rc.21](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.20...v5.0.0-rc.21) (2026-12-07)




### Bug Fixes:

* [security] audit_log: count failed TOTP, OTP and recovery code attempts against the user ([CVE-2026-140445](https://cna.erlef.org/cves/CVE-2026-140445.html), [GHSA-7mpj-h8p2-6hxf](https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-7mpj-h8p2-6hxf)) by Paul Schoenfelder

## [v5.0.0-rc.20](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.19...v5.0.0-rc.20) (2026-12-07)




### Bug Fixes:

* [security] oauth2: resolve users through a primary read that requires pagination ([CVE-2026-142372](https://cna.erlef.org/cves/CVE-2026-142372.html), [GHSA-w35m-cw7f-6fpm](https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-w35m-cw7f-6fpm)) by Paul Schoenfelder

* [security] oauth2: reject a sign-in whose identity's user can no longer be read ([CVE-2026-142372](https://cna.erlef.org/cves/CVE-2026-142372.html), [GHSA-w35m-cw7f-6fpm](https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-w35m-cw7f-6fpm)) by NotACop38

## [v5.0.0-rc.19](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.18...v5.0.0-rc.19) (2026-12-03)
### Breaking Changes:

* support Assent 0.4 (#1264) by bgchoi



### Features:

* a `:resources` option limits the plug helpers to some authenticated resources (#1261) by diogomrts

### Bug Fixes:

* [security] keep strategy secrets out of the audit log ([CVE-2026-139967](https://cna.erlef.org/cves/CVE-2026-139967.html), [GHSA-m7jx-358r-4v58](https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-m7jx-358r-4v58)) by Glenn Rempe

* [security] audit_log: keep recovery codes and OAuth2 tokens out of the audit log too ([CVE-2026-139967](https://cna.erlef.org/cves/CVE-2026-139967.html), [GHSA-m7jx-358r-4v58](https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-m7jx-358r-4v58)) by Zach Daniel

* api_key: log a refused API key sign-in as a failure by Zach Daniel

* remember_me: pass the plug opts to the sign-in read (#1268) by GamerZero

* return an auth error for non-map subject params and non-binary tokens (#1263) by Sai Asish Y

## [v5.0.0-rc.18](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.17...v5.0.0-rc.18) (2026-11-18)




### Bug Fixes:

* use prepend?: true for revoke/reset by Zach Daniel

* set remote_ip to nil when the peer is a unix socket (#1262) by Sai Asish Y

## [v5.0.0-rc.17](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.16...v5.0.0-rc.17) (2026-11-07)




### Bug Fixes:

* apple: accept Assent's `openid_default_scope: nil`, so the strategy compiles (#1258) by Torkild Gundersen Kjevik

* password: return {:ok, record} when authentication tokens are disabled (#1256) by JCSchoeman96

## [v5.0.0-rc.16](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.15...v5.0.0-rc.16) (2026-11-03)




### Bug Fixes:

* [security] require assent ~> 0.3.2, which fixes [EEF-CVE-2026-117656](https://osv.dev/vulnerability/EEF-CVE-2026-117656) in Sign in with Apple, and update jose to 1.11.13 by Zach Daniel

* use Ash.Resource.Record.t() in the Jwt.subject_matches_record?/2 spec by Zach Daniel

* authorize stored-token lookups for revocation instead of skipping authorization by smellyboy55

* don't rewrite an anonymous session in retrieve_from_session (#1236) by Onni Hakala

* oauth2: don't warn about unverified emails when registration is disabled (#1250) by Vasilis Spilka

* audit_log: store record arguments by subject, so their events can be written (#1246) by azmaveth

* dynamic_oidc: generate an OidcConnection resource that compiles (#1248) by azmaveth

* accept a reset token when validating against an unsaved record by Zach Daniel

* order AshAuthentication's transformers after SetPrimaryActions by Zach Daniel

* otp: accept IdentityBruteForcePreparation on a hand-written OTP sign-in by Zach Daniel

* [security] totp: bind confirm_setup to its setup token's user, and let policies govern the setup actions ([CVE-2026-119215](https://cna.erlef.org/cves/CVE-2026-119215.html), [GHSA-gx67-694c-655c](https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-gx67-694c-655c)) by Zach Daniel

* [security] log_out_everywhere: revoke tokens on every password change, and let resets succeed ([CVE-2026-110826](https://cna.erlef.org/cves/CVE-2026-110826.html), [GHSA-j6f8-qcj9-gh4r](https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-j6f8-qcj9-gh4r)) by azmaveth

* [security] refuse a preparation-based OTP brute_force_strategy with registration ([CVE-2026-118505](https://cna.erlef.org/cves/CVE-2026-118505.html), [GHSA-55gf-3263-4r39](https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-55gf-3263-4r39)) by Zach Daniel

* [security] refuse a brute_force_strategy whose actions lack its preparation ([CVE-2026-118505](https://cna.erlef.org/cves/CVE-2026-118505.html), [GHSA-55gf-3263-4r39](https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-55gf-3263-4r39)) by azmaveth

* update transformer ordering by Zach Daniel

## [v5.0.0-rc.15](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.14...v5.0.0-rc.15) (2026-10-16)
### Breaking Changes:

* align the OAuth2 and OIDC DSLs with what Assent reads (#1229) by James Harton

* require an `identity_resource` and resolve OAuth2/OIDC users by `iss`/`sub` by James Harton

* propagate sender failures as action errors (#1126) by James Harton

* convert request actions from read to generic action (#1125)

BREAKING CHANGE: Password reset request and magic link request actions

are now generated as `:action` type instead of `:read`. Users with

custom `:read` request actions must migrate to `:action` type.

Changes:

- Password and magic link transformers now generate `:action` type

for request actions instead of `:read`

- Both strategies now auto-generate a `get_by_<identity_field>` read

action for user lookup

- Request action implementations use the lookup action internally

- Validators now only accept `:action` type with helpful error messages

- Actions modules simplified to only handle `:action` type

- Added upgrade function for 5.0.0 to help migrate custom actions

Closes #837 by James Harton

* Support Assent v0.3.0 OIDC-based Google strategy (#1098) by Josh Price

* change token revoked action from read to generic action (#1124) by James Harton



### Features:

* password: accept POST as well as GET for the `sign_in_with_token` phase by James Harton

* oauth2: opt-in IdP-initiated login via request-phase restart (#1205) by James Harton

* igniter: add ash_authentication.add_strategy.dynamic_oidc installer by Zach Daniel

* add dynamic_oidc strategy + OidcConnection resource extension by Zach Daniel

* register webauthn in `ash_authentication.add_strategy` dispatcher (#1167) by James Harton

* add Okta authentication strategy (#1163) by Zach Daniel

* add Igniter generator for the WebAuthn strategy (#1160) by James Harton

* add WebAuthn/Passkey authentication strategy (#1159) by James Harton

* add igniter generator for OTP strategy (#1157) by James Harton

* Add OTP strategy (#1141) by Torkild Gundersen Kjevik

* brute-force protection for password and magic link sign-in (#1154) by James Harton

* add Igniter generators for OAuth2/OIDC strategies (#1149) by James Harton

* add recovery code authentication strategy (#1135) by adamtharani

* add microsoft strategy (#1136) by MikaelFangel

* Add TOTP authentication strategy. (#1086) by James Harton

* add support for extra JWT claims (#1122) by James Harton

* make auto signout possible in AshAuthentication.Phoenix  (#1070) by Abdessabour Moutik

### Improvements:

* discover token and audit log resources via `ash_domains` (#1204) by James Harton

* replace `mix_audit` with `mix hex.audit` in the `mix check` gate (#1202) by James Harton

* escape `@reflected_param` in the oauth2 interstitial for consistency by James Harton

* OAuth2/OIDC POST callback + form_post interstitial (Sign in with Apple) (#1187) by James Harton

* support `private_key` in Apple strategy (#1177) by schwarz

* add `warn_on_missing_identity_resource?` opt-out for OAuth2-family strategies by James Harton

* generated confirmation sender demonstrates identity-link copy by James Harton

* add `require_identity_resource` upgrade step for 5.0 by James Harton

* move Phoenix concerns out of AA igniters (#1145) by James Harton

* split igniter generators into per-strategy and per-add-on tasks (#1143) by James Harton

* add `grace_period` option to TOTP strategy (#1134) by James Harton

* add `remember_me` to password sign-in strategy by default (#1131) by Zach Daniel

### Bug Fixes:

* properly set ash authentication context in oidc plug (#1242) by Zach Daniel

* use proper name in transformer dependency by Zach Daniel

* RecoveryCode: allow the verify action to return `nil` (#1240) by James Harton

* don't make token `endpoints` a compile-time dependency (#1239) by GamerZero

* don't delete the session when a resource requires a tenant (#1198) by bars0udin

* logout everywhere strategy notifications (#1228) by Alt-iOS

* compare the provider's email on the OAuth2 sign-in path by James Harton

* compare the provider's email before attaching an OAuth2 sign-in by James Harton

* confirmation: bind the confirmation token to the record it updates by James Harton

* namespace `dynamic_oidc` user identities by connection by James Harton

* password: enforce `require_confirmed_with` on the action itself by James Harton

* validate both halves of a subject at every decode site by James Harton

* totp: stamp the purpose claim on two-step setup tokens by James Harton

* plug: renew the session when a user is stored in it by James Harton

* remember_me: match the sign-in guard to the key the session actually uses by James Harton

* plug: consult `jti` revocation when reading a session by James Harton

* stop trusting unverified token claims in the revocation path by James Harton

* serialise single-use token revocation on read-action sign-in by James Harton

* audit_log: require a configured salt for `ip_privacy_mode :hash` by James Harton

* password: escape the identity interpolated into the reset-request log by James Harton

* oauth2: clear the callback session on every path that had one by James Harton

* api_key: bound and canonicalise API key segments before decoding by James Harton

* oauth2: mark the provider tokens as sensitive (#1220) by James Harton

* oauth2: select the provider uid by `@uid_keys` order, not term order (#1223) by James Harton

* audit_log: match `Forwarded` parameter names case-insensitively (#1218) by James Harton

* oauth2: check every upsert field in the anti-hijacking verifier (#1225) by James Harton

* remember_me: surface a failed token revocation during logout (#1216) by James Harton

* audit_log: make `include_strategies` filter the logged actions (#1208) by James Harton

* return error tuple from Jwt.peek/1 on malformed tokens (#1201) by Sai Asish Y

* escape interpolated values in confirmation and magic link forms by James Harton

* remove a duplicate call in the installer by Dmitry Maganov

* remember-me after-action hook returns query instead of empty records (#1190) (#1191) by James Harton

* filter auto-generated get_by_<identity_field> lookup actions (#1186) by Tom Clarke

* oauth2: wire up private_key_jwt for non-Apple OIDC strategies (#1180) by sidler92

* propagate Ash context opts in TOTP setup confirmation changes (#1170) by Arjan Scherpenisse

* generate a user identity resource in the upgrader when one is missing by James Harton

* pass `user_id` to identity upsert as a dynamic atom key by James Harton

* register `Ash.Policy.Authorizer` on the WebAuthn credential resource (#1164) by James Harton

* WebAuthn optional dependency compilation (#1162) by Jechol Lee

* use `conn.remote_ip` over peer data for audit log (#1156) by quintinm-dev

* gracefully degrade row locks on data layers without lock support (#1158) by James Harton

* atomic token revocation across auth flows (#1153) by James Harton

* remove duplicate codegen in password strategy and standardize migration names (#1150) by Josh Price

* skip destroy/read_expired actions when `log_lifetime` is `:infinity` by James Harton

* error when `require_token_presence_for_authentication?` is set without `store_all_tokens?` by James Harton

* use struct access for calculation context (#1133) by James Harton

* improve TOTP documentation and calculation robustness (#1130) by James Harton

* return `{:error, AuthenticationFailed.t}` from `Jwt.token_for_user/2` (#1123) by James Harton

* preserve existing context when adding request context (#1121) by James Harton

* add `token` to Phoenix filter_parameters during installation (#1120) by James Harton

## [v5.0.0-rc.14](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.13...v5.0.0-rc.14) (2026-09-16)
### Breaking Changes:

* require an `identity_resource` and resolve OAuth2/OIDC users by `iss`/`sub` by James Harton

* propagate sender failures as action errors (#1126) by James Harton

* convert request actions from read to generic action (#1125)

BREAKING CHANGE: Password reset request and magic link request actions

are now generated as `:action` type instead of `:read`. Users with

custom `:read` request actions must migrate to `:action` type.

Changes:

- Password and magic link transformers now generate `:action` type

for request actions instead of `:read`

- Both strategies now auto-generate a `get_by_<identity_field>` read

action for user lookup

- Request action implementations use the lookup action internally

- Validators now only accept `:action` type with helpful error messages

- Actions modules simplified to only handle `:action` type

- Added upgrade function for 5.0.0 to help migrate custom actions

Closes #837 by James Harton

* Support Assent v0.3.0 OIDC-based Google strategy (#1098) by Josh Price

* change token revoked action from read to generic action (#1124) by James Harton



### Features:

* password: accept POST as well as GET for the `sign_in_with_token` phase by James Harton

* oauth2: opt-in IdP-initiated login via request-phase restart (#1205) by James Harton

* igniter: add ash_authentication.add_strategy.dynamic_oidc installer by Zach Daniel

* add dynamic_oidc strategy + OidcConnection resource extension by Zach Daniel

* register webauthn in `ash_authentication.add_strategy` dispatcher (#1167) by James Harton

* add Okta authentication strategy (#1163) by Zach Daniel

* add Igniter generator for the WebAuthn strategy (#1160) by James Harton

* add WebAuthn/Passkey authentication strategy (#1159) by James Harton

* add igniter generator for OTP strategy (#1157) by James Harton

* Add OTP strategy (#1141) by Torkild Gundersen Kjevik

* brute-force protection for password and magic link sign-in (#1154) by James Harton

* add Igniter generators for OAuth2/OIDC strategies (#1149) by James Harton

* add recovery code authentication strategy (#1135) by adamtharani

* add microsoft strategy (#1136) by MikaelFangel

* Add TOTP authentication strategy. (#1086) by James Harton

* add support for extra JWT claims (#1122) by James Harton

* make auto signout possible in AshAuthentication.Phoenix  (#1070) by Abdessabour Moutik

### Improvements:

* discover token and audit log resources via `ash_domains` (#1204) by James Harton

* replace `mix_audit` with `mix hex.audit` in the `mix check` gate (#1202) by James Harton

* escape `@reflected_param` in the oauth2 interstitial for consistency by James Harton

* OAuth2/OIDC POST callback + form_post interstitial (Sign in with Apple) (#1187) by James Harton

* support `private_key` in Apple strategy (#1177) by schwarz

* add `warn_on_missing_identity_resource?` opt-out for OAuth2-family strategies by James Harton

* generated confirmation sender demonstrates identity-link copy by James Harton

* add `require_identity_resource` upgrade step for 5.0 by James Harton

* move Phoenix concerns out of AA igniters (#1145) by James Harton

* split igniter generators into per-strategy and per-add-on tasks (#1143) by James Harton

* add `grace_period` option to TOTP strategy (#1134) by James Harton

* add `remember_me` to password sign-in strategy by default (#1131) by Zach Daniel

### Bug Fixes:

* compare the provider's email on the OAuth2 sign-in path by James Harton

* compare the provider's email before attaching an OAuth2 sign-in by James Harton

* confirmation: bind the confirmation token to the record it updates by James Harton

* namespace `dynamic_oidc` user identities by connection by James Harton

* password: enforce `require_confirmed_with` on the action itself by James Harton

* validate both halves of a subject at every decode site by James Harton

* totp: stamp the purpose claim on two-step setup tokens by James Harton

* plug: renew the session when a user is stored in it by James Harton

* remember_me: match the sign-in guard to the key the session actually uses by James Harton

* plug: consult `jti` revocation when reading a session by James Harton

* stop trusting unverified token claims in the revocation path by James Harton

* serialise single-use token revocation on read-action sign-in by James Harton

* audit_log: require a configured salt for `ip_privacy_mode :hash` by James Harton

* password: escape the identity interpolated into the reset-request log by James Harton

* oauth2: clear the callback session on every path that had one by James Harton

* api_key: bound and canonicalise API key segments before decoding by James Harton

* oauth2: mark the provider tokens as sensitive (#1220) by James Harton

* oauth2: select the provider uid by `@uid_keys` order, not term order (#1223) by James Harton

* audit_log: match `Forwarded` parameter names case-insensitively (#1218) by James Harton

* oauth2: check every upsert field in the anti-hijacking verifier (#1225) by James Harton

* remember_me: surface a failed token revocation during logout (#1216) by James Harton

* audit_log: make `include_strategies` filter the logged actions (#1208) by James Harton

* return error tuple from Jwt.peek/1 on malformed tokens (#1201) by Sai Asish Y

* escape interpolated values in confirmation and magic link forms by James Harton

* remove a duplicate call in the installer by Dmitry Maganov

* remember-me after-action hook returns query instead of empty records (#1190) (#1191) by James Harton

* filter auto-generated get_by_<identity_field> lookup actions (#1186) by Tom Clarke

* oauth2: wire up private_key_jwt for non-Apple OIDC strategies (#1180) by sidler92

* propagate Ash context opts in TOTP setup confirmation changes (#1170) by Arjan Scherpenisse

* generate a user identity resource in the upgrader when one is missing by James Harton

* pass `user_id` to identity upsert as a dynamic atom key by James Harton

* register `Ash.Policy.Authorizer` on the WebAuthn credential resource (#1164) by James Harton

* WebAuthn optional dependency compilation (#1162) by Jechol Lee

* use `conn.remote_ip` over peer data for audit log (#1156) by quintinm-dev

* gracefully degrade row locks on data layers without lock support (#1158) by James Harton

* atomic token revocation across auth flows (#1153) by James Harton

* remove duplicate codegen in password strategy and standardize migration names (#1150) by Josh Price

* skip destroy/read_expired actions when `log_lifetime` is `:infinity` by James Harton

* error when `require_token_presence_for_authentication?` is set without `store_all_tokens?` by James Harton

* use struct access for calculation context (#1133) by James Harton

* improve TOTP documentation and calculation robustness (#1130) by James Harton

* return `{:error, AuthenticationFailed.t}` from `Jwt.token_for_user/2` (#1123) by James Harton

* preserve existing context when adding request context (#1121) by James Harton

* add `token` to Phoenix filter_parameters during installation (#1120) by James Harton

## [v5.0.0-rc.13](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.12...v5.0.0-rc.13) (2026-08-25)




### Bug Fixes:

* return error tuple from Jwt.peek/1 on malformed tokens (#1201) by Sai Asish Y

* escape interpolated values in confirmation and magic link forms by James Harton

* remove a duplicate call in the installer by Dmitry Maganov

* remember-me after-action hook returns query instead of empty records (#1190) (#1191) by James Harton

### Improvements:

* escape `@reflected_param` in the oauth2 interstitial for consistency by James Harton

## [v5.0.0-rc.12](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.11...v5.0.0-rc.12) (2026-07-08)




### Bug Fixes:

* filter auto-generated get_by_<identity_field> lookup actions (#1186) by Tom Clarke

* oauth2: wire up private_key_jwt for non-Apple OIDC strategies (#1180) by sidler92

* propagate Ash context opts in TOTP setup confirmation changes (#1170) by Arjan Scherpenisse

### Improvements:

* OAuth2/OIDC POST callback + form_post interstitial (Sign in with Apple) (#1187) by James Harton

* support `private_key` in Apple strategy (#1177) by schwarz

## [v5.0.0-rc.11](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.10...v5.0.0-rc.11) (2026-06-15)
### Breaking Changes:

* require an `identity_resource` and resolve OAuth2/OIDC users by `iss`/`sub` by James Harton

* propagate sender failures as action errors (#1126) by James Harton

* convert request actions from read to generic action (#1125)

BREAKING CHANGE: Password reset request and magic link request actions

are now generated as `:action` type instead of `:read`. Users with

custom `:read` request actions must migrate to `:action` type.

Changes:

- Password and magic link transformers now generate `:action` type

for request actions instead of `:read`

- Both strategies now auto-generate a `get_by_<identity_field>` read

action for user lookup

- Request action implementations use the lookup action internally

- Validators now only accept `:action` type with helpful error messages

- Actions modules simplified to only handle `:action` type

- Added upgrade function for 5.0.0 to help migrate custom actions

Closes #837 by James Harton

* Support Assent v0.3.0 OIDC-based Google strategy (#1098) by Josh Price

* change token revoked action from read to generic action (#1124) by James Harton



### Features:

* igniter: add ash_authentication.add_strategy.dynamic_oidc installer by Zach Daniel

* add dynamic_oidc strategy + OidcConnection resource extension by Zach Daniel

* register webauthn in `ash_authentication.add_strategy` dispatcher (#1167) by James Harton

* add Okta authentication strategy (#1163) by Zach Daniel

* add Igniter generator for the WebAuthn strategy (#1160) by James Harton

* add WebAuthn/Passkey authentication strategy (#1159) by James Harton

* add igniter generator for OTP strategy (#1157) by James Harton

* Add OTP strategy (#1141) by Torkild Gundersen Kjevik

* brute-force protection for password and magic link sign-in (#1154) by James Harton

* add Igniter generators for OAuth2/OIDC strategies (#1149) by James Harton

* add recovery code authentication strategy (#1135) by adamtharani

* add microsoft strategy (#1136) by MikaelFangel

* Add TOTP authentication strategy. (#1086) by James Harton

* add support for extra JWT claims (#1122) by James Harton

* make auto signout possible in AshAuthentication.Phoenix  (#1070) by Abdessabour Moutik

### Bug Fixes:

* generate a user identity resource in the upgrader when one is missing by James Harton

* pass `user_id` to identity upsert as a dynamic atom key by James Harton

* register `Ash.Policy.Authorizer` on the WebAuthn credential resource (#1164) by James Harton

* WebAuthn optional dependency compilation (#1162) by Jechol Lee

* use `conn.remote_ip` over peer data for audit log (#1156) by quintinm-dev

* gracefully degrade row locks on data layers without lock support (#1158) by James Harton

* remove duplicate codegen in password strategy and standardize migration names (#1150) by Josh Price

* skip destroy/read_expired actions when `log_lifetime` is `:infinity` by James Harton

* error when `require_token_presence_for_authentication?` is set without `store_all_tokens?` by James Harton

* use struct access for calculation context (#1133) by James Harton

* improve TOTP documentation and calculation robustness (#1130) by James Harton

* return `{:error, AuthenticationFailed.t}` from `Jwt.token_for_user/2` (#1123) by James Harton

* preserve existing context when adding request context (#1121) by James Harton

* add `token` to Phoenix filter_parameters during installation (#1120) by James Harton

### Improvements:

* add `warn_on_missing_identity_resource?` opt-out for OAuth2-family strategies by James Harton

* generated confirmation sender demonstrates identity-link copy by James Harton

* add `require_identity_resource` upgrade step for 5.0 by James Harton

* move Phoenix concerns out of AA igniters (#1145) by James Harton

* split igniter generators into per-strategy and per-add-on tasks (#1143) by James Harton

* add `grace_period` option to TOTP strategy (#1134) by James Harton

* add `remember_me` to password sign-in strategy by default (#1131) by Zach Daniel

## [v5.0.0-rc.10](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.9...v5.0.0-rc.10) (2026-06-14)
### Breaking Changes:

* require an `identity_resource` and resolve OAuth2/OIDC users by `iss`/`sub` by James Harton

* propagate sender failures as action errors (#1126) by James Harton

* convert request actions from read to generic action (#1125)

BREAKING CHANGE: Password reset request and magic link request actions

are now generated as `:action` type instead of `:read`. Users with

custom `:read` request actions must migrate to `:action` type.

Changes:

- Password and magic link transformers now generate `:action` type

for request actions instead of `:read`

- Both strategies now auto-generate a `get_by_<identity_field>` read

action for user lookup

- Request action implementations use the lookup action internally

- Validators now only accept `:action` type with helpful error messages

- Actions modules simplified to only handle `:action` type

- Added upgrade function for 5.0.0 to help migrate custom actions

Closes #837 by James Harton

* Support Assent v0.3.0 OIDC-based Google strategy (#1098) by Josh Price

* change token revoked action from read to generic action (#1124) by James Harton



### Features:

* igniter: add ash_authentication.add_strategy.dynamic_oidc installer by Zach Daniel

* add dynamic_oidc strategy + OidcConnection resource extension by Zach Daniel

* register webauthn in `ash_authentication.add_strategy` dispatcher (#1167) by James Harton

* add Okta authentication strategy (#1163) by Zach Daniel

* add Igniter generator for the WebAuthn strategy (#1160) by James Harton

* add WebAuthn/Passkey authentication strategy (#1159) by James Harton

* add igniter generator for OTP strategy (#1157) by James Harton

* Add OTP strategy (#1141) by Torkild Gundersen Kjevik

* brute-force protection for password and magic link sign-in (#1154) by James Harton

* add Igniter generators for OAuth2/OIDC strategies (#1149) by James Harton

* add recovery code authentication strategy (#1135) by adamtharani

* add microsoft strategy (#1136) by MikaelFangel

* Add TOTP authentication strategy. (#1086) by James Harton

* add support for extra JWT claims (#1122) by James Harton

* make auto signout possible in AshAuthentication.Phoenix  (#1070) by Abdessabour Moutik

### Bug Fixes:

* register `Ash.Policy.Authorizer` on the WebAuthn credential resource (#1164) by James Harton

* WebAuthn optional dependency compilation (#1162) by Jechol Lee

* use `conn.remote_ip` over peer data for audit log (#1156) by quintinm-dev

* gracefully degrade row locks on data layers without lock support (#1158) by James Harton

* remove duplicate codegen in password strategy and standardize migration names (#1150) by Josh Price

* skip destroy/read_expired actions when `log_lifetime` is `:infinity` by James Harton

* error when `require_token_presence_for_authentication?` is set without `store_all_tokens?` by James Harton

* use struct access for calculation context (#1133) by James Harton

* improve TOTP documentation and calculation robustness (#1130) by James Harton

* return `{:error, AuthenticationFailed.t}` from `Jwt.token_for_user/2` (#1123) by James Harton

* preserve existing context when adding request context (#1121) by James Harton

* add `token` to Phoenix filter_parameters during installation (#1120) by James Harton

### Improvements:

* generated confirmation sender demonstrates identity-link copy by James Harton

* add `require_identity_resource` upgrade step for 5.0 by James Harton

* move Phoenix concerns out of AA igniters (#1145) by James Harton

* split igniter generators into per-strategy and per-add-on tasks (#1143) by James Harton

* add `grace_period` option to TOTP strategy (#1134) by James Harton

* add `remember_me` to password sign-in strategy by default (#1131) by Zach Daniel

## [5.0.0-rc.9](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.8...5.0.0-rc.9) (2026-05-11)




### Features:

* igniter: add ash_authentication.add_strategy.dynamic_oidc installer by Zach Daniel

* add dynamic_oidc strategy + OidcConnection resource extension by Zach Daniel

* register webauthn in `ash_authentication.add_strategy` dispatcher (#1167) by James Harton

## [5.0.0-rc.8](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.7...5.0.0-rc.8) (2026-05-08)




### Features:

* register webauthn in `ash_authentication.add_strategy` dispatcher (#1167) by James Harton

## [v5.0.0-rc.7](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.6...v5.0.0-rc.7) (2026-05-04)




### Bug Fixes:

* register `Ash.Policy.Authorizer` on the WebAuthn credential resource (#1164) by James Harton

## [v5.0.0-rc.6](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.5...v5.0.0-rc.6) (2026-05-04)




### Features:

* add Okta authentication strategy (#1163) by Zach Daniel

* add Igniter generator for the WebAuthn strategy (#1160) by James Harton

* add WebAuthn/Passkey authentication strategy (#1159) by James Harton

### Bug Fixes:

* WebAuthn optional dependency compilation (#1162) by Jechol Lee

* use `conn.remote_ip` over peer data for audit log (#1156) by quintinm-dev

## [v5.0.0-rc.5](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.4...v5.0.0-rc.5) (2026-04-30)




### Bug Fixes:

* gracefully degrade row locks on data layers without lock support (#1158) by James Harton

## [v5.0.0-rc.4](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.3...v5.0.0-rc.4) (2026-04-30)




### Features:

* add igniter generator for OTP strategy (#1157) by James Harton

* Add OTP strategy (#1141) by Torkild Gundersen Kjevik

* brute-force protection for password and magic link sign-in (#1154) by James Harton

## [v5.0.0-rc.3](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.2...v5.0.0-rc.3) (2026-04-13)




### Features:

* add Igniter generators for OAuth2/OIDC strategies (#1149) by James Harton

### Bug Fixes:

* remove duplicate codegen in password strategy and standardize migration names (#1150) by Josh Price

## [v5.0.0-rc.2](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.1...v5.0.0-rc.2) (2026-04-12)




### Features:

* add recovery code authentication strategy (#1135) by adamtharani

* add microsoft strategy (#1136) by MikaelFangel

### Bug Fixes:

* skip destroy/read_expired actions when `log_lifetime` is `:infinity` by James Harton

* error when `require_token_presence_for_authentication?` is set without `store_all_tokens?` by James Harton

### Improvements:

* move Phoenix concerns out of AA igniters (#1145) by James Harton

* split igniter generators into per-strategy and per-add-on tasks (#1143) by James Harton

## [v5.0.0-rc.1](https://github.com/team-alembic/ash_authentication/compare/v5.0.0-rc.0...v5.0.0-rc.1) (2026-02-09)




### Bug Fixes:

* use struct access for calculation context (#1133) by James Harton

* use struct access for calculation context by James Harton

* improve TOTP documentation and calculation robustness (#1130) by James Harton

* improve TOTP documentation and calculation robustness by James Harton

### Improvements:

* add `grace_period` option to TOTP strategy (#1134) by James Harton

* add `remember_me` to password sign-in strategy by default (#1131) by Zach Daniel

## [v5.0.0-rc.0](https://github.com/team-alembic/ash_authentication/compare/v4.13.7...v5.0.0-rc.0) (2026-01-27)
### Breaking Changes:

* propagate sender failures as action errors (#1126) by James Harton

* propagate sender failures as action errors by James Harton

* convert request actions from read to generic action (#1125) by James Harton

* change token revoked action from read to generic action (#1124) by James Harton



### Features:

* Add TOTP authentication strategy. (#1086) by James Harton

* add TOTP authentication components and routes by James Harton

* totp: add `read_secret_from` option for AshCloak support by James Harton

* add support for extra JWT claims (#1122) by James Harton

* make auto signout possible in AshAuthentication.Phoenix  (#1070) by Abdessabour Moutik

* added options to allow for the specification of the endpoints + a template function for the live socket id by Abdessabour Moutik

### Bug Fixes:

* add backwards compatibility for confirmation sender return values by James Harton

* address PR review feedback by James Harton

* address PR review feedback by James Harton

* address additional PR review feedback by James Harton

* add nimble_totp as required dependency by James Harton

* restore code accidentally removed during rebase by James Harton

* return `{:error, AuthenticationFailed.t}` from `Jwt.token_for_user/2` (#1123) by James Harton

* validate ApiKey.Plug header prefix regex starts with a ^ (start of line check) by skanderm

* use `inspect/1` for regex in error message by skanderm

* preserve existing context when adding request context (#1121) by James Harton

* add `token` to Phoenix filter_parameters during installation (#1120) by James Harton

### Improvements:

* consolidate audit log code and remove redundant nil checks by James Harton

## [v4.13.7](https://github.com/team-alembic/ash_authentication/compare/v4.13.6...v4.13.7) (2026-01-13)




### Bug Fixes:

* skip remember_me token generation when AAP handles it via redirect (#1119) by James Harton

* error caused by after_action ordering (#1112) by capoccias

## [v4.13.6](https://github.com/team-alembic/ash_authentication/compare/v4.13.5...v4.13.6) (2026-01-04)




### Improvements:

* properly configure remember_me strategy in installer by Zach Daniel

## [v4.13.5](https://github.com/team-alembic/ash_authentication/compare/v4.13.4...v4.13.5) (2026-01-04)




### Bug Fixes:

* check for expr compatibility in hash password changej (#1114) by Zach Daniel

* Add `remember_me` argument to generated magic link sign in action (#1108) by sevenseacat

* Add `remember_me` argument to generated magic link sign in action by sevenseacat

* add upgrader to add remember_me to magic link sign-in actions by sevenseacat

* correct assert_has_patch assertion in upgrade test by sevenseacat

* audit_log: invalid magic links log as failure by Robert Graff

* correctly lock out assent 0.3 by James Harton

* lock assent at 0.2 until the next major release by James Harton

* add `--accounts` flag to add_strategy task (#1096) by James Harton

* fix failing test by Josh Price

* support :null atom from JOSE 1.11.11+ in JWT tenant validation (#1092) by Shahryar Tavakkoli

* support :null atom from JOSE 1.11.12 in JWT tenant validation by Shahryar Tavakkoli

### Improvements:

* add return_error_on_invalid_magic_link_token? config by Robert Graff

* Add MaybeGenerateTokenChange for remember me support in create actions (#1093) by weljoda

* Openid configuration uri type change (#1095) by andreas-ementio

## [v4.13.4](https://github.com/team-alembic/ash_authentication/compare/v4.13.3...v4.13.4) (2025-12-12)




### Bug Fixes:

* Add `remember_me` argument to generated magic link sign in action (#1108) by sevenseacat

* Add `remember_me` argument to generated magic link sign in action by sevenseacat

* add upgrader to add remember_me to magic link sign-in actions by sevenseacat

* correct assert_has_patch assertion in upgrade test by sevenseacat

* audit_log: invalid magic links log as failure by Robert Graff

### Improvements:

* add return_error_on_invalid_magic_link_token? config by Robert Graff

## [v4.13.3](https://github.com/team-alembic/ash_authentication/compare/v4.13.2...v4.13.3) (2025-12-01)




### Bug Fixes:

* correctly lock out assent 0.3 by James Harton

## [v4.13.2](https://github.com/team-alembic/ash_authentication/compare/v4.13.1...v4.13.2) (2025-11-30)




### Bug Fixes:

* lock assent at 0.2 until the next major release by James Harton

### Improvements:

* Add MaybeGenerateTokenChange for remember me support in create actions (#1093) by weljoda

* Openid configuration uri type change (#1095) by andreas-ementio

## [v4.13.1](https://github.com/team-alembic/ash_authentication/compare/v4.13.0...v4.13.1) (2025-11-28)




### Bug Fixes:

* add `--accounts` flag to add_strategy task (#1096) by James Harton

* fix failing test by Josh Price

* support :null atom from JOSE 1.11.11+ in JWT tenant validation (#1092) by Shahryar Tavakkoli

* support :null atom from JOSE 1.11.12 in JWT tenant validation by Shahryar Tavakkoli

## [v4.13.0](https://github.com/team-alembic/ash_authentication/compare/v4.12.0...v4.13.0) (2025-11-17)




### Features:

* Audit Logging add-on. (#1074) by James Harton

* Audit logging add-on. by James Harton

* enhance error messages in hash_password_change.ex (#1058) by pupdogg

* remember me strategy (#1016) by Robert Graff

### Bug Fixes:

* AuditLog Extract subject from read actions returning lists to prevent NULL subject in DB (#1080) by grempe

* don't use authorize?: false in the batcher by James Harton

* Jwt.token_for_resource typespec. by James Harton

* Add only existing sections into Ash.Resource of config.exs by aifrak

* Enforce unique actions per confirmation. (#1054) by James Harton

* Enforce unique actions per confirmation. by James Harton

* Don't atomize keys for Apple strategy (#1065) by Aake Gregertsen

* MagicLink: Propagate context opts in request preparation (#1061) by Arjan Scherpenisse

* no need to apply atomic constraints on hashed password by Zach Daniel

* remove confusing and unnecessary policies from installer by Zach Daniel

### Improvements:

* allow setting extra context on magic links (#1081) by Zach Daniel

* more conventional action result status by James Harton

* add allowlist for actions and strategies by James Harton

* Add warning message when logging sensitive fields by James Harton

* audit_log: add IP address privacy options with configurable truncation masks by James Harton

* default confirm action name to add-on name by James Harton

* add support for AshEvents.Events.ReplayChangeWrapper in validate_action_has_change (#1066) by Torkild Gundersen Kjevik

* pass magic link request source context to mail sender (#1048) by marcnnn

## [v4.12.0](https://github.com/team-alembic/ash_authentication/compare/v4.11.0...v4.12.0) (2025-10-20)




### Features:

* Audit Logging add-on. (#1074) by James Harton

## [v4.11.0](https://github.com/team-alembic/ash_authentication/compare/v4.10.0...v4.11.0) (2025-10-08)




### Features:

* enhance error messages in hash_password_change.ex (#1058) by pupdogg

### Bug Fixes:

* Jwt.token_for_resource typespec. by James Harton

* Add only existing sections into Ash.Resource of config.exs by aifrak

## [v4.10.0](https://github.com/team-alembic/ash_authentication/compare/v4.9.9...v4.10.0) (2025-09-11)




### Features:

* remember me strategy (#1016) by Robert Graff

### Bug Fixes:

* Enforce unique actions per confirmation. (#1054) by James Harton

* Enforce unique actions per confirmation. by James Harton

* Don't atomize keys for Apple strategy (#1065) by Aake Gregertsen

* MagicLink: Propagate context opts in request preparation (#1061) by Arjan Scherpenisse

* no need to apply atomic constraints on hashed password by Zach Daniel

* remove confusing and unnecessary policies from installer by Zach Daniel

### Improvements:

* default confirm action name to add-on name by James Harton

* add support for AshEvents.Events.ReplayChangeWrapper in validate_action_has_change (#1066) by Torkild Gundersen Kjevik

* pass magic link request source context to mail sender (#1048) by marcnnn

## [v4.9.9](https://github.com/team-alembic/ash_authentication/compare/v4.9.8...v4.9.9) (2025-07-29)




### Bug Fixes:

* ensure tenant is set when verifying magic link tokens by Zach Daniel

* resolve accounts option not affecting user/token resource defaults and add a exemple #1041 (#1045) by horberlan

### Improvements:

* comp-time error message on mismatching magic link action type by Zach Daniel

* better error message on invalid magic link token by Zach Daniel

## [v4.9.8](https://github.com/team-alembic/ash_authentication/compare/v4.9.7...v4.9.8) (2025-07-22)




### Improvements:

* API key auth for multi-tenancy resources by Steffen Beyer

## [v4.9.7](https://github.com/team-alembic/ash_authentication/compare/v4.9.6...v4.9.7) (2025-07-17)




### Bug Fixes:

* add `-i` flag alias for add_strategy task by Zach Daniel

## [v4.9.6](https://github.com/team-alembic/ash_authentication/compare/v4.9.5...v4.9.6) (2025-07-11)




### Bug Fixes:

* support --identity-field option in the installer by Zach Daniel

### Improvements:

* Pass all args to sign_in_with_token action of password strategies (#1009) by Jinkyou Son

## [v4.9.5](https://github.com/team-alembic/ash_authentication/compare/v4.9.4...v4.9.5) (2025-07-02)




### Bug Fixes:

* set private ash authentication context on query loads by Zach Daniel

* don't require session identifier if tokens not enabled by Zach Daniel

* don't require token resource for API keys by Zach Daniel

* Send opts to validate token (#1031) by Josep Jaume Rey

## [v4.9.4](https://github.com/team-alembic/ash_authentication/compare/v4.9.3...v4.9.4) (2025-06-19)




### Bug Fixes:

* ensure `require_confirmed_with` is honored when sign in tokens disabled by Zach Daniel

## [v4.9.3](https://github.com/team-alembic/ash_authentication/compare/v4.9.2...v4.9.3) (2025-06-18)




### Bug Fixes:

* ensure installer is idempotent by Zach Daniel

## [v4.9.2](https://github.com/team-alembic/ash_authentication/compare/v4.9.1...v4.9.2) (2025-06-17)




### Improvements:

* better verifier warning by Zach Daniel

## [v4.9.1](https://github.com/team-alembic/ash_authentication/compare/v4.9.0...v4.9.1) (2025-06-16)




### Improvements:

* add utility to revoke all session tokens (#1026) by Zach Daniel

* store jti in session when not requiring token storage by Zach Daniel

## [v4.9.0](https://github.com/team-alembic/ash_authentication/compare/v4.8.7...v4.9.0) (2025-05-30)




### Features:

* Password: Support password hashing with Argon2. (#998)

### Bug Fixes:

* set correct default on_error (#1008)

* Info.strategy_for_action/2 -> Info.find_strategy/3 (#1007)

* remove strict type validation on api key id type

* set `required?: true` when adding api key strategy

### Improvements:

* improve secret validation and security (#1010)

* use `after_verify` hook for secret module checks

* extract params from subject name (#1006)

## [v4.8.7](https://github.com/team-alembic/ash_authentication/compare/v4.8.6...v4.8.7) (2025-05-20)




### Bug Fixes:

* incorrect warning in password verifier.

* remove underscores from app name for prefix

### Improvements:

* Strategy.Custom: The `strategy_module` field is no longer required.

## [v4.8.6](https://github.com/team-alembic/ash_authentication/compare/v4.8.5...v4.8.6) (2025-05-16)




### Bug Fixes:

* remove underscores from app name for prefix

## [v4.8.5](https://github.com/team-alembic/ash_authentication/compare/v4.8.4...v4.8.5) (2025-05-15)




### Improvements:

* provide explicit name to api key strategy when installed

## [v4.8.4](https://github.com/team-alembic/ash_authentication/compare/v4.8.3...v4.8.4) (2025-05-15)




### Improvements:

* Confirmation: Provide a default accept phase form. (#986)

* pass along the action_input.context to the send_opts as `:context`. (#989)

## [v4.8.3](https://github.com/team-alembic/ash_authentication/compare/v4.8.2...v4.8.3) (2025-05-09)




### Bug Fixes:

* properly use path params for magic link token

## [v4.8.2](https://github.com/team-alembic/ash_authentication/compare/v4.8.1...v4.8.2) (2025-05-07)




### Bug Fixes:

* Typo (another) in `ash_authentication.add_strategy` task.

## [v4.8.1](https://github.com/team-alembic/ash_authentication/compare/v4.8.0...v4.8.1) (2025-05-07)




### Bug Fixes:

* Typo in `ash_authentication.add_strategy` task.

## [v4.8.0](https://github.com/team-alembic/ash_authentication/compare/v4.7.7...v4.8.0) (2025-05-07)




### Features:

* Add API key authentication strategy (#984)

### Bug Fixes:

* MagicLink: Add `require_interaction?` option to magic link strategy. (#976)

* SignInPreparation: Filter out users with nil hashed password field. (#982)

### Improvements:

* pass along the tenant claim(if exists) to the long-lived token (#981)

## [v4.7.7](https://github.com/team-alembic/ash_authentication/compare/v4.7.6...v4.7.7) (2025-04-29)




### Bug Fixes:

* Use correct bypass config key for confirmation CVE

### Improvements:

* support installing AshAuthentication on top of existing resources

## [v4.7.6](https://github.com/team-alembic/ash_authentication/compare/v4.7.5...v4.7.6) (2025-04-16)




### Bug Fixes:

* switch method back again to `:get` like its supposed to be ð¤¦ââï¸

## [v4.7.5](https://github.com/team-alembic/ash_authentication/compare/v4.7.4...v4.7.5) (2025-04-15)




### Bug Fixes:

* *actually* use `:post` as method for callback

## [v4.7.4](https://github.com/team-alembic/ash_authentication/compare/v4.7.3...v4.7.4) (2025-04-15)




### Bug Fixes:

* use get as method for callback phase in oauth2

## [v4.7.3](https://github.com/team-alembic/ash_authentication/compare/v4.7.2...v4.7.3) (2025-04-15)




### Improvements:

* better error message for `require_interaction?` option

## [v4.7.2](https://github.com/team-alembic/ash_authentication/compare/v4.7.1...v4.7.2) (2025-04-14)




### Bug Fixes:

* fix more email templates

## [v4.7.1](https://github.com/team-alembic/ash_authentication/compare/v4.7.0...v4.7.1) (2025-04-14)




### Bug Fixes:

* update generated email templates to use the correct link

## [v4.7.0](https://github.com/team-alembic/ash_authentication/compare/v4.6.4...v4.7.0) (2025-04-14)




### Improvements:

* mitigate medium-sev security issue for confirmation emails (#968)

For more information see the security advisory: https://github.com/team-alembic/ash_authentication/security/advisories/GHSA-3988-q8q7-p787

* generate `created_at` timestamp on add_strategy

## [v4.6.4](https://github.com/team-alembic/ash_authentication/compare/v4.6.3...v4.6.4) (2025-04-09)




### Bug Fixes:

* Potential timing attack introduced by #961. (#962)

* add guard clause when input is nil (#961)

* failing installer test.

* replace secret_for/3 with secret_for/4 in the igniter.ex (#953)

## [v4.6.3](https://github.com/team-alembic/ash_authentication/compare/v4.6.2...v4.6.3) (2025-03-27)




### Improvements:

* add `AshAuthentication.Plug.Helpers.assign_new_resources/4` (#951)

* Add a patchable empty `authentication.providers` section. (#952)

* delete_session on unsuccessful auth (#950)

## [v4.6.2](https://github.com/team-alembic/ash_authentication/compare/v4.6.1...v4.6.2) (2025-03-25)




### Bug Fixes:

* use `after_compile` hook for secrets verification, not after_verify

## [v4.6.1](https://github.com/team-alembic/ash_authentication/compare/v4.6.0...v4.6.1) (2025-03-25)




### Bug Fixes:

* make request_for_token_identity backwards compatible (#949)

* Multitenant magic link redirect (#945)

* properly match on `:ok` resp from generic reset action

## [v4.6.0](https://github.com/team-alembic/ash_authentication/compare/v4.5.6...v4.6.0) (2025-03-20)




### Features:

* add context to secret functions

* add context to secret functions

### Bug Fixes:

* add missing opts for multitenancy in various places

* set context when building changeset instead of calling action

## [v4.5.6](https://github.com/team-alembic/ash_authentication/compare/v4.5.5...v4.5.6) (2025-03-18)




### Bug Fixes:

* set min length constraint on password update in generators

### Improvements:

* use `touching?` option so log out everywhere is atomic

* Allow custom attribute name for created_at (#871)

* set `bcrypt_elixir` rounds to 1 in test.exs in installer

## [v4.5.5](https://github.com/team-alembic/ash_authentication/compare/v4.5.4...v4.5.5) (2025-03-12)




### Bug Fixes:

* Do not enforce confirm_at attribute type (#935)

## [v4.5.4](https://github.com/team-alembic/ash_authentication/compare/v4.5.3...v4.5.4) (2025-03-12)




### Bug Fixes:

* use create/update timestamp in installers

## [v4.5.3](https://github.com/team-alembic/ash_authentication/compare/v4.5.2...v4.5.3) (2025-03-07)




### Bug Fixes:

* fix the installer to only pass flags to nested tasks

* use proper postgres version in error message

* Added tenant to password reset sender opts (#930)

## [v4.5.2](https://github.com/team-alembic/ash_authentication/compare/v4.5.1...v4.5.2) (2025-02-25)




### Bug Fixes:

* ensure token expunger sets context that allows it to run (#921)

* pass `opts` to `Confirmation.Actions.store_changes/4`

* use the stringified tenant in the token

* JWT: Generate tenant claims and validate them. (#914)

* ensure that tenant is set and ferried through all operations

* pass tenant through token revoked check

* assume tokens are revoked on error

### Improvements:

* authorize with error to make expunge errors clearer

* Add tenant to new user confirmation sender (#920)

* Add multi tenant tests (#915)

* adding example repo for multi tenant enabled user

## [v4.5.1](https://github.com/team-alembic/ash_authentication/compare/v4.5.0...v4.5.1) (2025-02-14)




### Improvements:

* note on token error about upgrading ash_postgres

## [v4.5.0](https://github.com/team-alembic/ash_authentication/compare/v4.4.9...v4.5.0) (2025-02-13)




### Features:

* Add a `log_out_everywhere` add-on (#907)

* Add a `log_out_everywhere` add-on

### Bug Fixes:

* ensure that the token resource has only `:jti` as a primary key (#908)

* Sign in tokens only last 60 seconds, but they should still be revoked after use. (#906)

## [v4.4.9](https://github.com/team-alembic/ash_authentication/compare/v4.4.8...v4.4.9) (2025-02-11)




### Bug Fixes:

* Ensure that installer generated token revocation checking action is correct. (#905)

## [v4.4.8](https://github.com/team-alembic/ash_authentication/compare/v4.4.7...v4.4.8) (2025-02-04)




### Bug Fixes:

* fix marking hashed_password as `allow_nil?` in magic link installer

### Improvements:

* Allow authorization params to be defined using secret module (#900)

## [v4.4.7](https://github.com/team-alembic/ash_authentication/compare/v4.4.6...v4.4.7) (2025-02-02)




### Bug Fixes:

* downgrade assent

* OIDC: Not retrieving remote OIDC configuration.

## [v4.4.6](https://github.com/team-alembic/ash_authentication/compare/v4.4.5...v4.4.6) (2025-02-01)




### Bug Fixes:

* OIDC: Not retrieving remote OIDC configuration.

## [v4.4.5](https://github.com/team-alembic/ash_authentication/compare/v4.4.4...v4.4.5) (2025-01-27)




### Improvements:

* Add support for OAuth2 Code Verifier (#896)

## [v4.4.4](https://github.com/team-alembic/ash_authentication/compare/v4.4.3...v4.4.4) (2025-01-23)




### Improvements:

* make `hashed_password` optional if magic_link is also used

## [v4.4.3](https://github.com/team-alembic/ash_authentication/compare/v4.4.2...v4.4.3) (2025-01-23)




### Bug Fixes:

* downgrade assent and upgrade markdown files

## [v4.4.2](https://github.com/team-alembic/ash_authentication/compare/v4.4.1...v4.4.2) (2025-01-22)




### Bug Fixes:

* Format code and update cheat sheets (both part of currently failing build)

### Improvements:

* support sqlite in the installer

* Make the links in generated emails, clickable links (#890)

## [v4.4.1](https://github.com/team-alembic/ash_authentication/compare/v4.4.0...v4.4.1) (2025-01-16)




### Bug Fixes:

* without phoenix, don't use verified routes

## [v4.4.0](https://github.com/team-alembic/ash_authentication/compare/v4.3.12...v4.4.0) (2025-01-16)




### Features:

* add email sender igniters for swoosh (#835)

### Bug Fixes:

* properly parse multiple authentication strategies

## [v4.3.12](https://github.com/team-alembic/ash_authentication/compare/v4.3.11...v4.3.12) (2025-01-14)




### Bug Fixes:

* Fixed a link in the docs and pinned `Assent` to `0.2` (#884)

## [v4.3.11](https://github.com/team-alembic/ash_authentication/compare/v4.3.10...v4.3.11) (2025-01-13)




### Bug Fixes:

* fix google strategy dependency was requiring options it should not

* fixed `:sign_in_with_token` that was logging in user automatically even if confirmation is required and account is not confirmed (#875)

* don't pass argv through to resource generator

* convert UID to string when setting (#870)

* Fix converting tenant to string (#868)

* wrong Enum.concat in validate_attribute_unique_constraint (#869)

### Improvements:

* Removed use of `Assent.Config` (#877)

## [v4.3.10](https://github.com/team-alembic/ash_authentication/compare/v4.3.9...v4.3.10) (2025-01-02)




### Bug Fixes:

* generate change_password action with `require_atomic? false`

### Improvements:

* make unconfirmed user error like other errors

## [v4.3.9](https://github.com/team-alembic/ash_authentication/compare/v4.3.8...v4.3.9) (2024-12-31)




### Bug Fixes:

* move change_password action to password strategy setup

## [v4.3.8](https://github.com/team-alembic/ash_authentication/compare/v4.3.7...v4.3.8) (2024-12-31)




### Improvements:

* add `require_confirmed_with` option to password strategy  (#861)

## [v4.3.7](https://github.com/team-alembic/ash_authentication/compare/v4.3.6...v4.3.7) (2024-12-26)




### Bug Fixes:

* return an `AuthenticationFailed` error properly

* go back to generating the repo if its unavailable

* don't generate repo if its not present

### Improvements:

* use ets if postgres isn't available

* add `change_password` action to generated code

* use better action name for password reset

## [v4.3.6](https://github.com/team-alembic/ash_authentication/compare/v4.3.5...v4.3.6) (2024-12-20)




### Improvements:

* make igniter optional

* store all tokens by default in generators

## [v4.3.5](https://github.com/team-alembic/ash_authentication/compare/v4.3.4...v4.3.5) (2024-12-12)




### Bug Fixes:

* ensure that `auto_confirm_actions` does not override

* include tenant when checking identity conflicts

* handle tokens without a primary key encoded in sub, using `identity`

### Improvements:

* allow setting identity field to allow nil with password

## [v4.3.4](https://github.com/team-alembic/ash_authentication/compare/v4.3.3...v4.3.4) (2024-12-02)




### Bug Fixes:

* ensure tenant is passed through on password reset request

* invalidate magic link sign in on invalid token

* pass opts to confirm action invocations

### Improvements:

* add primary read action to users resource for atomic upgrade

* auto confirm on sign in with magic link in generators

* Add opts to retrieve funs of AshAuthentication.Plug.Helpers (#847)

## [v4.3.3](https://github.com/team-alembic/ash_authentication/compare/v4.3.2...v4.3.3) (2024-11-14)




### Bug Fixes:

* Use correct typespec for `AshAuthentication.Sender.send/3` callback (#836)

## [v4.3.2](https://github.com/team-alembic/ash_authentication/compare/v4.3.1...v4.3.2) (2024-11-13)




### Bug Fixes:

* The documentation says that we ignore sender returns, so we need to ignore them. (#838)

## [v4.3.1](https://github.com/team-alembic/ash_authentication/compare/v4.3.0...v4.3.1) (2024-11-12)




### Bug Fixes:

* RequestPasswordReset: fails when action called directly. (#833)

* ash_authentication.add_strategy: Generated password reset action names did not match the defaults. (#834)

* confirmation warning 'changeset has already been validated for action'

## [v4.3.0](https://github.com/team-alembic/ash_authentication/compare/v4.2.7...v4.3.0) (2024-11-05)




### Features:

* Strategy.Slack: Add direct support for Slack strategy. (#825)

* Strategy.Slack: Add direct support for Slack strategy.

### Bug Fixes:

* handle igniter/rewrite upgrades

* set sign_in_with_token action name properly

## [v4.2.7](https://github.com/team-alembic/ash_authentication/compare/v4.2.6...v4.2.7) (2024-11-01)




### Bug Fixes:

* change_attribute -> force_* to eliminate waring

## [v4.2.6](https://github.com/team-alembic/ash_authentication/compare/v4.2.5...v4.2.6) (2024-10-31)




### Improvements:

* run codegen after adding an auth strategy

## [v4.2.5](https://github.com/team-alembic/ash_authentication/compare/v4.2.4...v4.2.5) (2024-10-23)




### Bug Fixes:

* proper error instead of match error on not found user

## [v4.2.4](https://github.com/team-alembic/ash_authentication/compare/v4.2.3...v4.2.4) (2024-10-23)




### Bug Fixes:

* generate link using `confirm` instead of `token` in the generators

## [v4.2.3](https://github.com/team-alembic/ash_authentication/compare/v4.2.2...v4.2.3) (2024-10-19)




### Bug Fixes:

* respond to `--auth-strategy` option in installer

* issues with OIDC strategy (#800)

## [v4.2.2](https://github.com/team-alembic/ash_authentication/compare/v4.2.1...v4.2.2) (2024-10-15)




### Improvements:

* support registration via magic link (#796)

* support registration via magic link

* prevent account takeover hijacking by protecting against upserts against unconfirmed records

* add confirmation add on when identity_field is email

* implement our own identity checking instead of relying on eager_check

## [v4.2.1](https://github.com/team-alembic/ash_authentication/compare/v4.2.0...v4.2.1) (2024-10-14)




### Improvements:

* update igniter

## [v4.2.0](https://github.com/team-alembic/ash_authentication/compare/v4.1.0...v4.2.0) (2024-10-07)




### Features:

* add_strategy task (#794)

### Improvements:

* add `ash_authentication.add_strategy` task

* add atomic implementations for various changes/validations

* support `--auth-strategy` option when installing

## [v4.1.0](https://github.com/team-alembic/ash_authentication/compare/v4.0.4...v4.1.0) (2024-10-06)




### Features:

* Add AshAuthentication igniter installer (#782)

### Bug Fixes:

* handle options properly for subect to user (#786)

* setup options properly for ash 3.0 (#785)

### Improvements:

* igniter installer for user & user token resources

## [v4.0.4](https://github.com/team-alembic/ash_authentication/compare/v4.0.3...v4.0.4) (2024-09-01)




### Bug Fixes:

* update types and formatter

* add secret values to config

* sort new fields

* sort new types

* properly set allow_nil for apple secrets

* credo and sobelow warnings

### Improvements:

* add apple strategy (#750)

* add apple strategy

## [v4.0.3](https://github.com/team-alembic/ash_authentication/compare/v4.0.2...v4.0.3) (2024-08-22)




### Bug Fixes:

* allow overriding strategy defaults (#766)

* bug where `nil` is not allowed but is returned from secret functions.

* add back in accidentally removed debug errors code (#768)

* set options earlier in magic link/oauth2

### Improvements:

* avoid warning about comparison with `nil`

* set context in addition to tenant

* use `no_depend_modules` for better compile dependencies

* enable custom `http_adapters` (#760)

## [v4.0.2](https://github.com/team-alembic/ash_authentication/compare/v4.0.1...v4.0.2) (2024-08-05)




### Bug Fixes:

* only pass the "token" parameter to reset with token action (#748)

* handle case where `action.accept` is `nil`

### Improvements:

* validate that tokens are enabled when password resets are enabled. (#758)

* compile-time check to make sure that the configured `token_resource` is an Ash.Resource (#749)

* Tokens: improved compile-time validation of the token_resource option of the tokens DSL by checking that the passed value is an Ash.Resource.

* Tokens: removed unnecessary stuff from the test file.

* Tokens: fixed credo warning and changed some things after PR feedback

## [v4.0.1](https://github.com/team-alembic/ash_authentication/compare/v4.0.0...v4.0.1) (2024-06-11)




### Bug Fixes:

* no need to `allow_nil_input` for an unaccepted field

* correctly generate sign-in tokens when requested.

* ensure tenant is set when revoking tokens and on changeset for updating

* broken links in readme (#692)

* broken links

* bug in tokens required verifier.

## [4.0.0](https://github.com/team-alembic/ash_authentication/compare/v4.0.0-rc.7...4.0.0) (2024-05-10)
### Breaking Changes:

* Sign in tokens are enabled by default for the password strategy.

* Tokens are now enabled by default.



### Bug Fixes:

* Jwt: Include authentication interaction context when storing tokens.

* Strategy.Password: Reset tokens are single use. (#625)

* Confirmation: Only allow the confirmation token to be used once. (#623)

### Improvements:

* Only require tokens to be enabled when using a strategy which needs them.

* OIDC: Adjust dsl of OIDC reflect assent requirements (#538)

* Use `Ash` functions instead of generated domain functions.

## [v4.0.0-rc.7](https://github.com/team-alembic/ash_authentication/compare/v4.0.0-rc.6...v4.0.0-rc.7) (2024-05-10)




### Bug Fixes:

* Jwt: Include authentication interaction context when storing tokens.

### Improvements:

* Only require tokens to be enabled when using a strategy which needs them.

## [v4.0.0-rc.6](https://github.com/team-alembic/ash_authentication/compare/v4.0.0-rc.5...v4.0.0-rc.6) (2024-04-11)




### Improvements:

* OIDC: Adjust dsl of OIDC reflect assent requirements (#538)

## [v4.0.0-rc.5](https://github.com/team-alembic/ash_authentication/compare/v4.0.0-rc.4...v4.0.0-rc.5) (2024-04-10)

### Breaking Changes:

- Sign in tokens are enabled by default for the password strategy.

- Tokens are now enabled by default.

### Bug Fixes:

- Strategy.Password: Reset tokens are single use. (#625)

## [v4.0.0-rc.4](https://github.com/team-alembic/ash_authentication/compare/v4.0.0-rc.3...v4.0.0-rc.4) (2024-04-09)

### Improvements:

- Use `Ash` functions instead of generated domain functions.

## [v4.0.0-rc.3](https://github.com/team-alembic/ash_authentication/compare/v4.0.0-rc.2...v4.0.0-rc.3) (2024-04-08)

### Bug Fixes:

- Confirmation: Only allow the confirmation token to be used once. (#623)

## [v4.0.0-rc.2](https://github.com/team-alembic/ash_authentication/compare/v4.0.0-rc.1...v4.0.0-rc.2) (2024-04-02)

### Breaking Changes:

- Update to support Ash 3.0. (#599)

### Bug Fixes:

- allow future versions of ash rc

- Jwt: Ignore pre-release versions verifying token versions.

### Improvements:

- re-integrate ash_graphql and ash_json_api RCs.

## [v4.0.0-rc.1](https://github.com/team-alembic/ash_authentication/compare/v4.0.0-rc.0...v4.0.0-rc.1) (2024-04-01)

### Improvements:

- re-integrate ash_graphql and ash_json_api RCs.

## [v4.0.0-rc.0](https://github.com/team-alembic/ash_authentication/compare/v3.12.4...v4.0.0-rc.0) (2024-03-28)

### Breaking Changes:

- Update to support Ash 3.0. (#599)

### Bug Fixes:

- Jwt: Ignore pre-release versions verifying token versions.

## [v3.12.4](https://github.com/team-alembic/ash_authentication/compare/v3.12.3...v3.12.4) (2024-03-11)

### Improvements:

- infer `api` from a resource

## [v3.12.3](https://github.com/team-alembic/ash_authentication/compare/v3.12.2...v3.12.3) (2024-02-20)

## [v3.12.2](https://github.com/team-alembic/ash_authentication/compare/v3.12.1...v3.12.2) (2024-01-30)

### Bug Fixes:

- deps: mark ash_postgres as optional

### Improvements:

- support atom keys for uid in addition to strings (#556)

## [v3.12.1](https://github.com/team-alembic/ash_authentication/compare/v3.12.0...v3.12.1) (2024-01-25)

### Improvements:

- support atom keys for uid in addition to strings (#556)

## [v3.12.0](https://github.com/team-alembic/ash_authentication/compare/v3.11.16...v3.12.0) (2023-11-21)

### Features:

- Add Google strategy (#474)

- Add Google strategy

### Bug Fixes:

- include Google strategy cheat sheet

- Add documentation grouping for Google strategy

### Improvements:

- Change redirect_uri secret to be more flexible (#473)

## [v3.11.16](https://github.com/team-alembic/ash_authentication/compare/v3.11.15...v3.11.16) (2023-10-25)

### Bug Fixes:

- Change overwriting of refresh_token to not overwrite them with nil (#483)

### Improvements:

- Add id as an option for sourcing uid for UserIdentity (#481)

## [v3.11.15](https://github.com/team-alembic/ash_authentication/compare/v3.11.14...v3.11.15) (2023-09-22)

### Bug Fixes:

- ensure we aren't calling `Map.take` on `nil`

## [v3.11.14](https://github.com/team-alembic/ash_authentication/compare/v3.11.13...v3.11.14) (2023-09-22)

### Bug Fixes:

- TokenResource: don't silently drop notifications about token removal. (#432)

## [v3.11.13](https://github.com/team-alembic/ash_authentication/compare/v3.11.12...v3.11.13) (2023-09-22)

### Improvements:

- Allow all token lifetimes to be specified with a time unit.

## [v3.11.12](https://github.com/team-alembic/ash_authentication/compare/v3.11.11...v3.11.12) (2023-09-21)

### Bug Fixes:

- include `finch` in the dependencies.

- deprecated mint httpadapter (#425)

## [v3.11.11](https://github.com/team-alembic/ash_authentication/compare/v3.11.10...v3.11.11) (2023-09-21)

### Bug Fixes:

- include `finch` in the dependencies.

- deprecated mint httpadapter (#425)

## [v3.11.10](https://github.com/team-alembic/ash_authentication/compare/v3.11.9...v3.11.10) (2023-09-18)

### Bug Fixes:

- only use sign in token expiration for sign in tokens (#424)

## [v3.11.9](https://github.com/team-alembic/ash_authentication/compare/v3.11.8...v3.11.9) (2023-09-17)

### Bug Fixes:

- support generating tokens for other strategies.

### Improvements:

- support generating sign in tokens on register (#421)

- support generating sign in tokens on register

## [v3.11.8](https://github.com/team-alembic/ash_authentication/compare/v3.11.7...v3.11.8) (2023-08-16)

### Bug Fixes:

- correct spec for `Jwt.token_for_user` (#389)

## [v3.11.7](https://github.com/team-alembic/ash_authentication/compare/v3.11.6...v3.11.7) (2023-07-14)

### Bug Fixes:

- ensure that the `current_` atom exists at compile time. (#359)

## [v3.11.6](https://github.com/team-alembic/ash_authentication/compare/v3.11.5...v3.11.6) (2023-06-23)

### Bug Fixes:

- fix Logger deprecations for elixir 1.15 (#343)

## [v3.11.5](https://github.com/team-alembic/ash_authentication/compare/v3.11.4...v3.11.5) (2023-06-18)

### Bug Fixes:

- ConfirmationHookChange: use `Info.find_strategy/2..3` rather than a hard coded strategy name. (#336)

## [v3.11.4](https://github.com/team-alembic/ash_authentication/compare/v3.11.3...v3.11.4) (2023-06-15)

### Bug Fixes:

- primary keys are implicitly uniquely constrained. (#333)

## [v3.11.3](https://github.com/team-alembic/ash_authentication/compare/v3.11.2...v3.11.3) (2023-05-31)

### Bug Fixes:

- duplicate mime type for "json".

## [v3.11.2](https://github.com/team-alembic/ash_authentication/compare/v3.11.1...v3.11.2) (2023-05-28)

### Bug Fixes:

- Strategy.Password: Preparations should allow strategy to be passed in. (#314)

## [v3.11.1](https://github.com/team-alembic/ash_authentication/compare/v3.11.0...v3.11.1) (2023-05-04)

### Bug Fixes:

- correct oauth2 and getting started typos (#267)

## [v3.11.0](https://github.com/team-alembic/ash_authentication/compare/v3.10.8...v3.11.0) (2023-05-04)

### Features:

- OpenID Connect Strategy (#197)

- AshAuthentication.Strategy.Oidc: Add OpenID Connect strategy.

## [v3.10.8](https://github.com/team-alembic/ash_authentication/compare/v3.10.7...v3.10.8) (2023-04-28)

### Bug Fixes:

- PasswordValidation should associate errors with the field being â¦ (#279)

## [v3.10.7](https://github.com/team-alembic/ash_authentication/compare/v3.10.6...v3.10.7) (2023-04-28)

### Improvements:

- run CI on pull requests

## [v3.10.6](https://github.com/team-alembic/ash_authentication/compare/v3.10.5...v3.10.6) (2023-04-09)

### Improvements:

- require spark ~> 1.0 (#261)

## [v3.10.5](https://github.com/team-alembic/ash_authentication/compare/v3.10.4...v3.10.5) (2023-04-06)

### Improvements:

- add sign in tokens to password strategy (#252)

- add sign in tokens to password strategy

- convert `sign_in_with_token` into an action.

## [v3.10.4](https://github.com/team-alembic/ash_authentication/compare/v3.10.3...v3.10.4) (2023-04-03)

### Improvements:

- update spark (#254)

- update spark

## [v3.10.3](https://github.com/team-alembic/ash_authentication/compare/v3.10.2...v3.10.3) (2023-04-03)

### Improvements:

- update spark (#254)

- update spark

## [v3.10.2](https://github.com/team-alembic/ash_authentication/compare/v3.10.1...v3.10.2) (2023-03-06)

### Bug Fixes:

- respect `identity_relationship_user_id_attribute` on `Strategy.OAuth2.IdentityChange` (#213)

## [v3.10.1](https://github.com/team-alembic/ash_authentication/compare/v3.10.0...v3.10.1) (2023-03-06)

### Bug Fixes:

- fix failing JWT tests because of bad version regex.

## [v3.10.0](https://github.com/team-alembic/ash_authentication/compare/v3.9.6...v3.10.0) (2023-03-04)

### Breaking Changes:

- Configure accepted fields on register (#219)

## [v3.9.6](https://github.com/team-alembic/ash_authentication/compare/v3.9.5...v3.9.6) (2023-03-01)

### Improvements:

- allow registration and sign in to be disabled on password strategies. (#218)

## [v3.9.5](https://github.com/team-alembic/ash_authentication/compare/v3.9.4...v3.9.5) (2023-02-23)

### Improvements:

- support multiple otp apps w/resources (#209)

## [v3.9.4](https://github.com/team-alembic/ash_authentication/compare/v3.9.3...v3.9.4) (2023-02-22)

### Improvements:

- PasswordConfirmationValidation: allow `strategy_name` to be passed as an option. (#208)

## [v3.9.3](https://github.com/team-alembic/ash_authentication/compare/v3.9.2...v3.9.3) (2023-02-19)

### Bug Fixes:

- sign in preparation without identity resource (#198)

## [v3.9.2](https://github.com/team-alembic/ash_authentication/compare/v3.9.1...v3.9.2) (2023-02-12)

### Bug Fixes:

- Password.Transformer: don't force users to define a `hashed_password` argument to the register action. (#192)

## [v3.9.1](https://github.com/team-alembic/ash_authentication/compare/v3.9.0...v3.9.1) (2023-02-12)

### Bug Fixes:

- select `hashed_password` on sign in preparation

- don't allow special purpose tokens to be used for sign in. (#191)

### Improvements:

- add select_for_senders (#189)

- add select_for_senders

- include metadata declaration on register action

## [v3.9.0](https://github.com/team-alembic/ash_authentication/compare/v3.8.0...v3.9.0) (2023-02-09)

### Features:

- Add new "magic link" authentication strategy. (#184)

### Bug Fixes:

- validate uniqueness of strategy names. (#185)

- resources can appear in multiple apis, so we need to uniq them here (#169)

- put_add_on/2 was putting into strategies

### Improvements:

- Strategy.Custom: handle custom strategies as extensions. (#183)

- improve error message for badly formed token secrets (#181)

- add metadata declarations to actions that have a `token` (#164)

- validate signing secret is a string (#163)

## [v3.8.0](https://github.com/team-alembic/ash_authentication/compare/v3.7.9...v3.8.0) (2023-02-09)

### Features:

- Add new "magic link" authentication strategy. (#184)

### Bug Fixes:

- validate uniqueness of strategy names. (#185)

- resources can appear in multiple apis, so we need to uniq them here (#169)

- put_add_on/2 was putting into strategies

### Improvements:

- Strategy.Custom: handle custom strategies as extensions. (#183)

- improve error message for badly formed token secrets (#181)

- add metadata declarations to actions that have a `token` (#164)

- validate signing secret is a string (#163)

## [v3.7.9](https://github.com/team-alembic/ash_authentication/compare/v3.7.8...v3.7.9) (2023-02-09)

### Bug Fixes:

- validate uniqueness of strategy names. (#185)

- resources can appear in multiple apis, so we need to uniq them here (#169)

- put_add_on/2 was putting into strategies

### Improvements:

- Strategy.Custom: handle custom strategies as extensions. (#183)

- improve error message for badly formed token secrets (#181)

- add metadata declarations to actions that have a `token` (#164)

- validate signing secret is a string (#163)

## [v3.7.8](https://github.com/team-alembic/ash_authentication/compare/v3.7.7...v3.7.8) (2023-02-08)

### Bug Fixes:

- resources can appear in multiple apis, so we need to uniq them here (#169)

- put_add_on/2 was putting into strategies

### Improvements:

- Strategy.Custom: handle custom strategies as extensions. (#183)

- improve error message for badly formed token secrets (#181)

- add metadata declarations to actions that have a `token` (#164)

- validate signing secret is a string (#163)

## [v3.7.7](https://github.com/team-alembic/ash_authentication/compare/v3.7.6...v3.7.7) (2023-02-06)

### Bug Fixes:

- resources can appear in multiple apis, so we need to uniq them here (#169)

- put_add_on/2 was putting into strategies

### Improvements:

- improve error message for badly formed token secrets (#181)

- add metadata declarations to actions that have a `token` (#164)

- validate signing secret is a string (#163)

## [v3.7.6](https://github.com/team-alembic/ash_authentication/compare/v3.7.5...v3.7.6) (2023-01-30)

### Bug Fixes:

- resources can appear in multiple apis, so we need to uniq them here (#169)

- put_add_on/2 was putting into strategies

### Improvements:

- add metadata declarations to actions that have a `token` (#164)

- validate signing secret is a string (#163)

## [v3.7.5](https://github.com/team-alembic/ash_authentication/compare/v3.7.4...v3.7.5) (2023-01-30)

### Improvements:

- add metadata declarations to actions that have a `token` (#164)

- validate signing secret is a string (#163)

## [v3.7.4](https://github.com/team-alembic/ash_authentication/compare/v3.7.3...v3.7.4) (2023-01-30)

### Improvements:

- validate signing secret is a string (#163)

## [v3.7.3](https://github.com/team-alembic/ash_authentication/compare/v3.7.2...v3.7.3) (2023-01-18)

### Bug Fixes:

- Password: validate fields using both methods of allowing nil input. (#151)

## [v3.7.2](https://github.com/team-alembic/ash_authentication/compare/v3.7.1...v3.7.2) (2023-01-18)

### Improvements:

- AuthenticationFailed: store a `caused_by` value in authentication failures. (#145)

## [v3.7.1](https://github.com/team-alembic/ash_authentication/compare/v3.7.0...v3.7.1) (2023-01-18)

### Improvements:

- update ash & switch to new docs patterns (#146)

## [v3.7.0](https://github.com/team-alembic/ash_authentication/compare/v3.6.1...v3.7.0) (2023-01-18)

### Features:

- PasswordValidation: Add a validation which can check a password. (#144)

## [v3.6.1](https://github.com/team-alembic/ash_authentication/compare/v3.6.0...v3.6.1) (2023-01-15)

### Bug Fixes:

- don't call `hash_provider.valid?` on `nil` values (#135)

- use configured hashed_password_field

### Improvements:

- set confirmed field to `nil`, for reconfirmation (#136)

- set confirmed field to `nil`, for reconfirmation

- only change `confirmed_at_field` if its not changing, and only on updates

## [v3.6.0](https://github.com/team-alembic/ash_authentication/compare/v3.5.3...v3.6.0) (2023-01-13)

### Breaking Changes:

- TokenResource: Store the token subject in the token resource. (#133)

- TokenResource: Store the token subject in the token resource.

### Bug Fixes:

- don't call `hash_provider.valid?` on `nil` values (#135)

- use configured hashed_password_field

## [v3.5.3](https://github.com/team-alembic/ash_authentication/compare/v3.5.2...v3.5.3) (2023-01-13)

### Bug Fixes:

- Confirmation: send the original changeset to confirmation senders. (#132)

## [v3.5.2](https://github.com/team-alembic/ash_authentication/compare/v3.5.1...v3.5.2) (2023-01-12)

### Improvements:

- add user context when creating tokens (#129)

## [v3.5.1](https://github.com/team-alembic/ash_authentication/compare/v3.5.0...v3.5.1) (2023-01-12)

### Bug Fixes:

- missing icons in OAuth2 strategies. (#126)

## [v3.5.0](https://github.com/team-alembic/ash_authentication/compare/v3.4.2...v3.5.0) (2023-01-12)

### Breaking Changes:

- GitHub: Add GitHub authentication strategy. (#125)

## [v3.4.2](https://github.com/team-alembic/ash_authentication/compare/v3.4.1...v3.4.2) (2023-01-12)

### Bug Fixes:

- improve some error message/validation logic

### Improvements:

- add policy utilities and accompanying guide (#119)

- add policy utilities and accompanying guide

- fix build/warnings/dialyzer/format

## [v3.4.1](https://github.com/team-alembic/ash_authentication/compare/v3.4.0...v3.4.1) (2023-01-12)

### Bug Fixes:

- Confirmation: correctly generate confirmation token subjects. (#124)

## [v3.4.0](https://github.com/team-alembic/ash_authentication/compare/v3.3.1...v3.4.0) (2023-01-11)

### Features:

- Add token-required-for-authentication feature. (#116)

## [v3.3.1](https://github.com/team-alembic/ash_authentication/compare/v3.3.0...v3.3.1) (2023-01-09)

### Improvements:

- Set Ash actor and tenant when executing internal plugs. (#115)

## [v3.3.0](https://github.com/team-alembic/ash_authentication/compare/v3.2.2...v3.3.0) (2023-01-09)

### Features:

- Make strategy names optional where possible. (#113)

## [v3.2.2](https://github.com/team-alembic/ash_authentication/compare/v3.2.1...v3.2.2) (2023-01-08)

### Improvements:

- Allow the strategy name to be passed for password validations and changes. (#102)

## [v3.2.1](https://github.com/team-alembic/ash_authentication/compare/v3.2.0...v3.2.1) (2022-12-16)

### Improvements:

- add `icon` field to OAuth2 strategy. (#100)

## [v3.2.0](https://github.com/team-alembic/ash_authentication/compare/v3.1.0...v3.2.0) (2022-12-16)

### Features:

- Auth0: Add a pre-configured Auth0 strategy. (#99)

## [v3.1.0](https://github.com/team-alembic/ash_authentication/compare/v3.0.4...v3.1.0) (2022-12-14)

### Breaking Changes:

- Jwt: Use token signing secret into the DSL.

### Features:

- Add option to store all tokens when they're created. (#91)

### Improvements:

- remove the need for a strategy in changeset/query contexts. (#89)

- add transaction reason

- try a simpler way of ensuring module is compiled

## [v3.0.4](https://github.com/team-alembic/ash_authentication/compare/v3.0.3...v3.0.4) (2022-12-08)

### Improvements:

- update to latest ash version

## [v3.0.3](https://github.com/team-alembic/ash_authentication/compare/v3.0.2...v3.0.3) (2022-12-07)

### Bug Fixes:

- break potential compiler dependency loops. (#64)

## [v3.0.2](https://github.com/team-alembic/ash_authentication/compare/v3.0.1...v3.0.2) (2022-12-05)

### Improvements:

- supervisor: require that the user adds the supervisor to their OTP app. (#62)

## [v3.0.1](https://github.com/team-alembic/ash_authentication/compare/v3.0.0...v3.0.1) (2022-12-05)

### Improvements:

- actions: All actions now take optional arguments for the underlying API call. (#61)

## [v3.0.0](https://github.com/team-alembic/ash_authentication/compare/v2.0.1...v3.0.0) (2022-12-04)

### Breaking Changes:

- TokenResource: Move `TokenRevocation` -> `TokenResource`.

### Improvements:

- Confirmation: Store confirmation changes in the token resource.

## [v2.0.1](https://github.com/team-alembic/ash_authentication/compare/v2.0.0...v2.0.1) (2022-11-24)

### Improvements:

- Confirmation: Confirmation is not a strategy. (#46)

- Confirmation: Confirmation is not a strategy.

- Confirmation: Support more than one confirmation entity.

## [v2.0.0](https://github.com/team-alembic/ash_authentication/compare/v1.0.0...v2.0.0) (2022-11-22)

### Breaking Changes:

- Major redesign of DSL and code structure. (#35)

## [v1.0.0](https://github.com/team-alembic/ash_authentication/compare/v0.6.1...v1.0.0) (2022-11-15)

### Breaking Changes:

- OAuth2Authentication: Make the `site` option runtime configurable. (#31)

## [v0.6.1](https://github.com/team-alembic/ash_authentication/compare/v0.6.0...v0.6.1) (2022-11-15)

### Bug Fixes:

- OAuth2Authentication: Return the failure reason even if it's not a changeset. (#29)

## [v0.6.0](https://github.com/team-alembic/ash_authentication/compare/v0.5.0...v0.6.0) (2022-11-10)

### Features:

- OAuth2Authentication: Add support for generic OAuth2 endpoints. (#28)

## [v0.5.0](https://github.com/team-alembic/ash_authentication/compare/v0.4.3...v0.5.0) (2022-11-04)

### Features:

- Confirmation: Add extension that allows a user to be confirmed when created or updated. (#27)

## [v0.4.3](https://github.com/team-alembic/ash_authentication/compare/v0.4.2...v0.4.3) (2022-11-03)

### Improvements:

- docs: Improve endpoint docs for PasswordAuthentication and PasswordReset.

## [v0.4.2](https://github.com/team-alembic/ash_authentication/compare/v0.4.1...v0.4.2) (2022-11-03)

### Bug Fixes:

- PasswordReset: Generate the reset token using the target action, not the source action. (#25)

- PasswordReset: Generate the reset token using the target action, not the source action.

### Improvements:

- PasswordReset: rework PasswordReset to be a provider in it's own right - this means it has it's own routes, etc.

## [v0.4.1](https://github.com/team-alembic/ash_authentication/compare/v0.4.0...v0.4.1) (2022-11-03)

### Improvements:

- PasswordReset: A reset request is actually a query, not an update. (#23)

## [v0.4.0](https://github.com/team-alembic/ash_authentication/compare/v0.3.0...v0.4.0) (2022-11-02)

### Features:

- PasswordReset: allow users to request and reset their password. (#22)

## [v0.3.0](https://github.com/team-alembic/ash_authentication/compare/v0.2.1...v0.3.0) (2022-10-31)

### Features:

- Ash.PlugHelpers: Support standard actor configuration. (#16)

- Ash.PlugHelpers: Support standard actor configuration.

### Improvements:

- docs: change all references to `actor` to `user`.

## [v0.2.1](https://github.com/team-alembic/ash_authentication/compare/v0.2.0...v0.2.1) (2022-10-26)

### Bug Fixes:

- deprecation warnings caused by use of `Macro.expand_literal/2`.

### Improvements:

- move subject_name uniqueness validation to compile time.

- remove `generated: true` from macros.

## [v0.2.0](https://github.com/team-alembic/ash_authentication/compare/v0.1.0...v0.2.0) (2022-10-24)

### Features:

- PasswordAuthentication: Registration and authentication with local credentials (#4)

## [v0.1.0](https://github.com/team-alembic/ash_authentication/compare/v0.1.0...v0.1.0) (2022-09-27)
