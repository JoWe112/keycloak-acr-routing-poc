/*
 * Copyright 2026 Joakim Westlund
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package it.westlund.kc.passkey;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.requiredactions.WebAuthnPasswordlessRegisterFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RequiredActionProviderModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.WebAuthnCredentialModel;

/**
 * If the (already identified + verified) user has no passwordless WebAuthn
 * credential (passkey), adds the {@code webauthn-register-passwordless} required
 * action so the user must create one before this login completes.
 *
 * Keycloak has no in-flow passkey *registration* authenticator — enrolment is a
 * required action — so this bridges "user just verified with a password but has
 * no passkey" to "make them register a passkey".
 *
 * Enrolment is <b>mandatory</b>: a required action on the authentication session
 * cannot be skipped, so a user whose device cannot create a passkey cannot finish
 * this login. The step fails closed: if the required action is missing or
 * disabled in the realm (which Keycloak would otherwise skip silently, letting a
 * password-only user through), the flow fails instead of succeeding.
 */
public class RequirePasskeyEnrolmentAuthenticator implements Authenticator {

    private static final Logger LOG = Logger.getLogger(RequirePasskeyEnrolmentAuthenticator.class);

    /** Alias of Keycloak's built-in passkey-registration required action. */
    static final String REGISTER_PASSWORDLESS = WebAuthnPasswordlessRegisterFactory.PROVIDER_ID;

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        if (user == null) {
            // requiresUser() is true, so Keycloak should never call us without a
            // user. If it does, refuse rather than let the flow succeed userless.
            context.failure(AuthenticationFlowError.UNKNOWN_USER);
            return;
        }

        boolean hasPasskey = user.credentialManager()
                .getStoredCredentialsByTypeStream(WebAuthnCredentialModel.TYPE_PASSWORDLESS)
                .findAny().isPresent();
        if (hasPasskey) {
            context.success();
            return;
        }

        // Fail closed: a disabled/missing required action is skipped silently by
        // Keycloak, which would turn this step into a no-op.
        if (!isRegisterActionEnabled(context.getRealm())) {
            LOG.warnf("Required action '%s' is missing or disabled in realm '%s'; refusing to complete "
                    + "the passkey path without enrolment", REGISTER_PASSWORDLESS, context.getRealm().getName());
            context.failure(AuthenticationFlowError.INTERNAL_ERROR);
            return;
        }

        // Scope enrolment to THIS authentication only (auth session), not the
        // user account -- otherwise the action persists and would nag the user
        // on every later login, including the password-only path.
        context.getAuthenticationSession().addRequiredAction(REGISTER_PASSWORDLESS);
        context.success();
    }

    /** True if the passkey-registration required action exists and is enabled in the realm. */
    private static boolean isRegisterActionEnabled(RealmModel realm) {
        RequiredActionProviderModel action = realm.getRequiredActionProviderByAlias(REGISTER_PASSWORDLESS);
        return action != null && action.isEnabled();
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        // no-op: this step renders no form
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // no-op
    }

    @Override
    public void close() {
        // no-op
    }
}
