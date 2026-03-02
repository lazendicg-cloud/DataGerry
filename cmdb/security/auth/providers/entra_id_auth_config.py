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
Implementation of EntraIDAuthenticationProviderConfig
"""
import logging

from cmdb.security.auth.base_provider_config import BaseAuthProviderConfig

from cmdb.errors.provider import GroupMappingError

LOGGER = logging.getLogger(__name__)


# -------------------------------------------------------------------------------------------------------------------- #
#                                      EntraIDAuthenticationProviderConfig - CLASS                                       #
# -------------------------------------------------------------------------------------------------------------------- #
class EntraIDAuthenticationProviderConfig(BaseAuthProviderConfig):
    """
    Configuration class for the Entra ID (Azure AD) Authentication Provider.

    This class holds all settings needed to connect to Entra ID for authentication,
    including OAuth2/OIDC configuration and role-to-group mapping.

    Extends: BaseAuthProviderConfig

    Attributes:
        tenant_id (str): The Azure AD Tenant ID
        client_id (str): The Application (client) ID from Azure AD
        client_secret (str): The client secret for the application
        redirect_uri (str): The OAuth2 callback URI
        authority (str): The authority URL for authentication
        role_claim_name (str): The name of the claim containing roles in the token
        role_mapping (list): List of mappings from Entra ID roles to DataGerry groups
        default_group (int): Default group ID when no role mapping matches
    """

    DEFAULT_CONFIG_VALUES = {
        'active': False,
        'default_group': 2,
        'tenant_id': '',
        'client_id': '',
        'client_secret': '',
        'redirect_uri': '',
        'authority': 'https://login.microsoftonline.com',
        'role_claim_name': 'roles',
        'role_mapping': []
    }

    def __init__(
            self,
            active: bool = None,
            default_group: int = None,
            tenant_id: str = None,
            client_id: str = None,
            client_secret: str = None,
            redirect_uri: str = None,
            authority: str = None,
            role_claim_name: str = None,
            role_mapping: list = None,
            *args, **kwargs):
        """
        Initialize an Entra ID Authentication Provider Configuration instance

        Args:
            active (bool, optional): Whether the Entra ID provider is active. Defaults to False
            default_group (int, optional): Default group ID for users. Defaults to 2
            tenant_id (str, optional): Azure AD Tenant ID
            client_id (str, optional): Application (client) ID from Azure AD
            client_secret (str, optional): Client secret for the application
            redirect_uri (str, optional): OAuth2 callback URI
            authority (str, optional): Authority URL for authentication
            role_claim_name (str, optional): Token claim name containing roles
            role_mapping (list, optional): List of role-to-group mappings
        """
        active = active if active is not None else False
        self.default_group = int(default_group or EntraIDAuthenticationProviderConfig.
                                 DEFAULT_CONFIG_VALUES.get('default_group'))
        self.tenant_id: str = tenant_id or EntraIDAuthenticationProviderConfig. \
            DEFAULT_CONFIG_VALUES.get('tenant_id')
        self.client_id: str = client_id or EntraIDAuthenticationProviderConfig. \
            DEFAULT_CONFIG_VALUES.get('client_id')
        self.client_secret: str = client_secret or EntraIDAuthenticationProviderConfig. \
            DEFAULT_CONFIG_VALUES.get('client_secret')
        self.redirect_uri: str = redirect_uri or EntraIDAuthenticationProviderConfig. \
            DEFAULT_CONFIG_VALUES.get('redirect_uri')
        self.authority: str = authority or EntraIDAuthenticationProviderConfig. \
            DEFAULT_CONFIG_VALUES.get('authority')
        self.role_claim_name: str = role_claim_name or EntraIDAuthenticationProviderConfig. \
            DEFAULT_CONFIG_VALUES.get('role_claim_name')
        self.role_mapping: list = role_mapping or EntraIDAuthenticationProviderConfig. \
            DEFAULT_CONFIG_VALUES.get('role_mapping')

        super().__init__(active)

    def get_group_for_role(self, entra_role: str) -> int:
        """
        Get the internal group ID mapped to a specific Entra ID role

        Args:
            entra_role (str): The Entra ID role name

        Returns:
            int: The corresponding internal group ID, or default_group if no mapping found
        """
        try:
            return next(int(mapping['group_id']) for mapping in self.role_mapping
                        if mapping.get('entra_role', '').lower() == entra_role.lower())
        except StopIteration:
            LOGGER.warning(f"No role mapping found for '{entra_role}', using default group {self.default_group}")
            return self.default_group

    def get_authorization_url(self) -> str:
        """
        Get the OAuth2 authorization URL for initiating the login flow

        Returns:
            str: The full authorization URL
        """
        return f"{self.authority}/{self.tenant_id}/oauth2/v2.0/authorize"

    def get_token_url(self) -> str:
        """
        Get the OAuth2 token endpoint URL

        Returns:
            str: The full token endpoint URL
        """
        return f"{self.authority}/{self.tenant_id}/oauth2/v2.0/token"

    def get_scopes(self) -> list:
        """
        Get the OAuth2 scopes for authentication

        Returns:
            list: List of scope strings
        """
        return ['openid', 'profile', 'email', 'User.Read']
