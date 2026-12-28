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

import java.util.List;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

/**
 * Registers {@link RequirePasskeyEnrolmentAuthenticator} with Keycloak under the
 * provider ID {@value #PROVIDER_ID} (discovered through
 * {@code META-INF/services/org.keycloak.authentication.AuthenticatorFactory}).
 *
 * The authenticator is stateless, so one shared instance serves every session.
 * It can only be set to REQUIRED or DISABLED: ALTERNATIVE and CONDITIONAL make no
 * sense for a step that never asks the user for anything. It has no configuration.
 */
public class RequirePasskeyEnrolmentAuthenticatorFactory implements AuthenticatorFactory {

    public static final String PROVIDER_ID = "require-passkey-enrolment";
    private static final RequirePasskeyEnrolmentAuthenticator INSTANCE =
            new RequirePasskeyEnrolmentAuthenticator();
    private static final Requirement[] REQUIREMENT_CHOICES =
            new Requirement[]{Requirement.REQUIRED, Requirement.DISABLED};

    @Override
    public Authenticator create(KeycloakSession session) {
        return INSTANCE;
    }

    @Override
    public void init(Config.Scope config) { }

    @Override
    public void postInit(KeycloakSessionFactory factory) { }

    @Override
    public void close() { }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "Require passkey enrolment (if none)";
    }

    @Override
    public String getReferenceCategory() {
        return null;
    }

    @Override
    public boolean isConfigurable() {
        return false;
    }

    @Override
    public Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public String getHelpText() {
        return "If the authenticated user has no passwordless WebAuthn (passkey) credential, requires them "
                + "to register one (webauthn-register-passwordless) before this login completes. Enrolment "
                + "cannot be skipped. Fails the flow if that required action is disabled.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return List.of();
    }
}
