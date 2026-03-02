# DATAGERRY - OpenSource Enterprise CMDB
# Copyright (C) 2025 becon GmbH
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as
# published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
"""
Implementation of EntraIDAuthenticationProvider
"""
import base64
import json
import logging
import secrets
from datetime import datetime, timezone
from typing import Optional

import requests
from authlib.integrations.requests_client import OAuth2Session

from cmdb.manager import (
    UsersManager,
    SecurityManager,
)

from cmdb.models.user_model import CmdbUser
from cmdb.security.auth.base_authentication_provider import BaseAuthenticationProvider
from cmdb.security.auth.providers.entra_id_auth_config import EntraIDAuthenticationProviderConfig

from cmdb.errors.provider import AuthenticationError
from cmdb.errors.manager import BaseManagerUpdateError
from cmdb.errors.manager.users_manager import UsersManagerGetError, UsersManagerInsertError

# -------------------------------------------------------------------------------------------------------------------- #

LOGGER = logging.getLogger(__name__)

# -------------------------------------------------------------------------------------------------------------------- #
#                                          EntraIDAuthenticationProvider - CLASS                                          #
# -------------------------------------------------------------------------------------------------------------------- #
class EntraIDAuthenticationProvider(BaseAuthenticationProvider):
    """
    Entra ID (Azure AD) authentication provider that integrates with Microsoft Entra ID
    to authenticate users using OAuth2/OpenID Connect.

    This provider extracts role claims from the ID token and maps them to DataGerry groups.

    Extends: BaseAuthenticationProvider

    Attributes:
        PASSWORD_ABLE (bool): Flag indicating if the provider supports password-based authentication
        EXTERNAL_PROVIDER (bool): Flag indicating if the provider is an external authentication source
        PROVIDER_CONFIG_CLASS: The associated configuration class for this provider
    """
    PASSWORD_ABLE: bool = False
    EXTERNAL_PROVIDER: bool = True
    PROVIDER_CONFIG_CLASS = EntraIDAuthenticationProviderConfig

    def __init__(self,
                 config: EntraIDAuthenticationProviderConfig = None,
                 security_manager: SecurityManager = None,
                 users_manager: UsersManager = None):
        """
        Initialize the Entra ID authentication provider.

        Args:
            config (EntraIDAuthenticationProviderConfig, optional): The Entra ID provider configuration
            security_manager (SecurityManager, optional): The security manager instance
            users_manager (UsersManager, optional): The users manager instance
        """
        super().__init__(config=config,
                         security_manager=security_manager,
                         users_manager=users_manager)

    def _create_oauth_session(self) -> OAuth2Session:
        """
        Create an OAuth2 session for Entra ID

        Returns:
            OAuth2Session: Configured OAuth2 session
        """
        return OAuth2Session(
            client_id=self.config.client_id,
            client_secret=self.config.client_secret,
            token_endpoint_auth_method='client_secret_post'
        )

    def get_authorization_url(self, redirect_uri: str = None, state: str = None) -> tuple[str, str]:
        """
        Get the authorization URL for initiating the OAuth2 flow

        Args:
            redirect_uri (str, optional): Override the redirect URI
            state (str, optional): Optional state parameter for CSRF protection

        Returns:
            tuple: (authorization_url, state)
        """
        oauth = self._create_oauth_session()
        
        redirect = redirect_uri or self.config.redirect_uri
        scopes = self.config.get_scopes()
        
        url, state = oauth.create_authorization_url(
            self.config.get_authorization_url(),
            state=state,
            redirect_uri=redirect,
            scope=' '.join(scopes)
        )
        
        return url, state

    def exchange_code_for_tokens(self, code: str, redirect_uri: str = None) -> dict:
        """
        Exchange authorization code for access and ID tokens.

        Uses a direct HTTP POST to the token endpoint instead of authlib's
        OAuth2Session so that no server-side state is required between the
        authorization-URL step and this token-exchange step.

        Args:
            code (str): Authorization code from Entra ID callback
            redirect_uri (str, optional): Override the redirect URI

        Returns:
            dict: Token response containing access_token, id_token, etc.

        Raises:
            AuthenticationError: If the token exchange fails
        """
        redirect = redirect_uri or self.config.redirect_uri
        token_url = self.config.get_token_url()

        scopes = self.config.get_scopes()

        payload = {
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': redirect,
            'client_id': self.config.client_id,
            'client_secret': self.config.client_secret,
            'scope': ' '.join(scopes),
        }

        LOGGER.debug("Exchanging code for tokens at %s with redirect_uri=%s", token_url, redirect)

        try:
            response = requests.post(token_url, data=payload, timeout=30)
        except requests.RequestException as err:
            raise AuthenticationError(f"Token endpoint request failed: {err}") from err

        if response.status_code != 200:
            LOGGER.error(
                "Token exchange failed: status=%s body=%s",
                response.status_code, response.text
            )
            raise AuthenticationError(
                f"Token exchange failed (HTTP {response.status_code}): {response.text}"
            )

        token = response.json()

        if 'error' in token:
            LOGGER.error("Token endpoint returned error: %s – %s", token.get('error'), token.get('error_description'))
            raise AuthenticationError(
                f"Token endpoint error '{token['error']}': {token.get('error_description', '')}"
            )

        LOGGER.debug("Token exchange succeeded; keys in response: %s", list(token.keys()))
        return token

    def validate_token(self, id_token: str) -> dict:
        """
        Decode and extract claims from the ID token.

        The token signature is intentionally not re-verified here because it has
        already been obtained via a server-to-server token exchange (not supplied
        by an untrusted client).  Microsoft's public keys change periodically and
        pulling them on every login is expensive; full cryptographic verification
        can be added later with authlib's JsonWebToken if required.

        Args:
            id_token (str): The ID token from Entra ID

        Returns:
            dict: Decoded token claims

        Raises:
            AuthenticationError: If the token cannot be decoded
        """
        try:
            # A JWT is three Base64url-encoded segments separated by '.'
            parts = id_token.split('.')
            if len(parts) != 3:
                raise AuthenticationError("ID token is not a valid JWT (expected 3 segments)")

            # Decode the payload (second segment).
            # Add padding so Python's base64 module is happy.
            payload_b64 = parts[1]
            padding = 4 - len(payload_b64) % 4
            if padding != 4:
                payload_b64 += '=' * padding

            payload_bytes = base64.urlsafe_b64decode(payload_b64)
            claims = json.loads(payload_bytes.decode('utf-8'))

            LOGGER.debug("Decoded ID token claims for sub=%s", claims.get('sub', '<unknown>'))
            return claims
        except AuthenticationError:
            raise
        except Exception as err:
            raise AuthenticationError(f"Token validation failed: {err}") from err

    def get_user_info(self, access_token: str) -> dict:
        """
        Get user information from Microsoft Graph API

        Args:
            access_token (str): Access token for API calls

        Returns:
            dict: User information from Microsoft Graph

        Raises:
            AuthenticationError: If API call fails
        """
        try:
            headers = {
                'Authorization': f'Bearer {access_token}',
                'Content-Type': 'application/json'
            }
            
            # Get user info from Microsoft Graph
            response = requests.get(
                'https://graph.microsoft.com/v1.0/me',
                headers=headers,
                timeout=30
            )
            
            if response.status_code != 200:
                LOGGER.error(
                    "Microsoft Graph /v1.0/me call failed: status=%s body=%s",
                    response.status_code, response.text
                )
                raise AuthenticationError(
                    f"Microsoft Graph API returned HTTP {response.status_code}: {response.text}"
                )

            user_data = response.json()
            LOGGER.debug(
                "Graph API user info retrieved: id=%s upn=%s",
                user_data.get('id', '<unknown>'),
                user_data.get('userPrincipalName', '<unknown>')
            )
            return user_data

        except AuthenticationError:
            raise
        except requests.RequestException as err:
            raise AuthenticationError(f"Failed to call Microsoft Graph API: {err}") from err

    def _extract_roles_from_token(self, id_token_claims: dict) -> list:
        """
        Extract role claims from the ID token

        Args:
            id_token_claims (dict): Claims from the ID token

        Returns:
            list: List of role strings
        """
        role_claim_name = self.config.role_claim_name
        roles = id_token_claims.get(role_claim_name, [])
        
        if not isinstance(roles, list):
            roles = [roles]
            
        LOGGER.debug(f"Extracted roles from token: {roles}")
        return roles

    def _map_roles_to_group(self, roles: list) -> int:
        """
        Map Entra ID roles to DataGerry group

        Args:
            roles (list): List of role strings from the token

        Returns:
            int: DataGerry group ID
        """
        for role in roles:
            group_id = self.config.get_group_for_role(role)
            if group_id != self.config.default_group:
                LOGGER.debug(f"Mapped role '{role}' to group {group_id}")
                return group_id
        
        # No role mapping found, use default
        LOGGER.debug(f"No role mapping found, using default group {self.config.default_group}")
        return self.config.default_group

    def authenticate(self, user_name: str, password: str, authorization_code: str = None) -> CmdbUser:
        """
        Authenticate a user using Entra ID

        This method handles two authentication flows:
        1. With authorization code (OAuth2 flow) - primary method
        2. With username/password (for testing, not recommended for production)

        Args:
            user_name (str): Username or email (can be used for lookup)
            password (str): Password or authorization code
            authorization_code (str, optional): OAuth2 authorization code

        Raises:
            AuthenticationError: If authentication fails

        Returns:
            CmdbUser: The authenticated CMDB user object
        """
        if not authorization_code:
            # For Entra ID, we need an authorization code
            raise AuthenticationError(
                "Entra ID authentication requires an authorization code. "
                "Please use the OAuth2 login flow."
            )

        try:
            # Step 1: Exchange code for tokens
            LOGGER.info("Starting Entra ID token exchange for authorization code (length=%d)", len(authorization_code))
            token_response = self.exchange_code_for_tokens(authorization_code)
            
            access_token = token_response.get('access_token')
            id_token = token_response.get('id_token')
            
            LOGGER.debug(
                "Token exchange result: access_token=%s, id_token=%s, keys=%s",
                'present' if access_token else 'MISSING',
                'present' if id_token else 'MISSING',
                list(token_response.keys())
            )

            if not access_token:
                raise AuthenticationError("Token response from Entra ID is missing 'access_token'")
            if not id_token:
                raise AuthenticationError("Token response from Entra ID is missing 'id_token'")
            
            # Step 2: Get user info from Microsoft Graph
            user_info = self.get_user_info(access_token)

            # Step 3: Decode the id_token to extract claims (roles, email, etc.)
            id_token_claims = self.validate_token(id_token) if id_token else {}

            # Step 4: Extract email/UPN and primary identifier
            user_email = self._get_user_email(user_info, id_token_claims)
            user_principal_name = user_info.get('userPrincipalName', '')

            LOGGER.debug(
                "Entra ID user: upn=%s email=%s displayName=%s",
                user_principal_name, user_email, user_info.get('displayName', '')
            )

            # Roles can appear either inside the decoded JWT claims or as a
            # top-level field returned by some token endpoints.
            roles = id_token_claims.get(self.config.role_claim_name, [])
            if not roles:
                roles = token_response.get('roles', [])
            if not isinstance(roles, list):
                roles = [roles]
            
            # Step 5: Map roles to DataGerry group
            group_id = self._map_roles_to_group(roles)
            
            # Step 6: Find or create user in DataGerry
            user_instance = None

            try:
                # Try to find user by UPN.
                # get_user_by() returns None (not an exception) when not found.
                user_instance = self.users_manager.get_user_by({'user_name': user_principal_name})
            except UsersManagerGetError:
                # DB/query error — treat as "not found" and fall through to creation
                user_instance = None

            if user_instance is not None:
                # Existing user — sync group if it changed
                if user_instance.group_id != group_id:
                    LOGGER.info(
                        "Updating group for Entra ID user '%s': %s → %s",
                        user_principal_name, user_instance.group_id, group_id
                    )
                    user_instance.group_id = group_id
                    self.users_manager.update_user(user_instance.public_id, user_instance)
                    user_instance = self.users_manager.get_user(user_instance.public_id)
            else:
                # New user — provision automatically
                LOGGER.info("Creating new DataGerry user from Entra ID: %s", user_principal_name)

                new_user_data = {
                    'user_name': user_principal_name,
                    'email': user_email or user_principal_name,
                    'active': True,
                    'group_id': group_id,
                    'registration_time': datetime.now(timezone.utc),
                    'authenticator': EntraIDAuthenticationProvider.get_name(),
                    'first_name': user_info.get('givenName', ''),
                    'last_name': user_info.get('surname', ''),
                }

                try:
                    new_public_id = self.users_manager.insert_user(new_user_data)
                    user_instance = self.users_manager.get_user(new_public_id)
                except UsersManagerInsertError as err:
                    raise AuthenticationError(f"Failed to create user '{user_principal_name}': {err}") from err

            if user_instance is None:
                raise AuthenticationError(
                    f"Could not find or create DataGerry user for '{user_principal_name}'"
                )

            return user_instance
            
        except AuthenticationError:
            raise
        except Exception as err:
            LOGGER.error(f"Entra ID authentication error: {err}", exc_info=True)
            raise AuthenticationError(f"Authentication failed: {err}") from err

    def _get_user_email(self, user_info: dict, id_token_claims: dict) -> Optional[str]:
        """
        Extract email from user info or token claims

        Args:
            user_info (dict): User info from Microsoft Graph
            id_token_claims (dict): Claims from ID token

        Returns:
            str: Email address or None
        """
        # Try various sources for email
        email = user_info.get('mail')
        if not email:
            email = user_info.get('userPrincipalName')
        if not email and id_token_claims:
            email = id_token_claims.get('email')
        if not email and id_token_claims:
            email = id_token_claims.get('upn')
            
        return email

    def is_active(self) -> bool:
        """
        Check if the Entra ID authentication provider is active

        Returns:
            bool: True if the provider is active, False otherwise
        """
        return self.config.active

    def get_login_url(self) -> str:
        """
        Get the OAuth2 authorization URL for the login flow

        Returns:
            str: The authorization URL
        """
        state = secrets.token_urlsafe(32)
        url, _ = self.get_authorization_url(state=state)
        return url
