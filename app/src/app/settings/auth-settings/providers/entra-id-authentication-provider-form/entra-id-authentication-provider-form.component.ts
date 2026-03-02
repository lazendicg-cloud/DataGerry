/*
* DATAGERRY - OpenSource Enterprise CMDB
* Copyright (C) 2026 becon GmbH
*
* This program is free software: you can redistribute it and/or modify
* it under the terms of the GNU Affero General Public License as
* published by the Free Software Foundation, either version 3 of the
* License, or (at your option) any later version.
*
* This program is distributed in the hope that it will be useful,
* but WITHOUT ANY WARRANTY; without even the implied warranty of
* MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
* GNU Affero General Public License for more details.
*
* You should have received a copy of the GNU Affero General Public License
* along with this program. If not, see <https://www.gnu.org/licenses/>.
*/
import { Component, Input, OnInit } from '@angular/core';
import { UntypedFormArray, UntypedFormControl, UntypedFormGroup, FormGroup } from '@angular/forms';

import { AuthProvider } from '../../../../modules/auth/models/providers';
import { Group } from '../../../../management/models/group';
/* ------------------------------------------------------------------------------------------------------------------ */

@Component({
    selector: 'cmdb-entra-id-authentication-provider-form',
    templateUrl: './entra-id-authentication-provider-form.component.html',
    styleUrls: ['./entra-id-authentication-provider-form.component.scss'],
    standalone: false
})
export class EntraIDAuthenticationProviderFormComponent implements OnInit {

    // The configuration form for the Entra ID auth provider
    public form: UntypedFormGroup;

    // The parent holder of the auth settings provider array
    public parent: UntypedFormArray;

    // Auth provider type
    public provider: AuthProvider;

    // List of available groups for mapping
    @Input() public groups: Array<Group> = [];

    /* -------------------------------------------------- GETTER/SETTER ------------------------------------------------- */

    @Input('parent')
    public set Parent(form: UntypedFormArray) {
        this.parent = form;
        this.parent.insert(2, new UntypedFormGroup({
            class_name: new UntypedFormControl('EntraIDAuthenticationProvider'),
            config: this.form
        }));
    }

    @Input('provider')
    public set Provider(provider: AuthProvider) {
        this.provider = provider;
        if (provider && provider.config) {
            // Patch existing configuration values
            this.form.patchValue(provider.config);

            // Load role mappings if they exist
            if (provider.config.role_mapping && Array.isArray(provider.config.role_mapping)) {
                this.clearRoleMappings();
                provider.config.role_mapping.forEach((mapping: any, index: number) => {
                    this.addRoleMapping(mapping);
                });
            }
        }
    }

    // Role mapping form array
    public get roleMappingControl(): UntypedFormArray {
        return this.form.get('role_mapping') as UntypedFormArray;
    }

    /* ------------------------------------------------------------------------------------------------------------------ */
    /*                                                     LIFE CYCLE                                                     */
    /* ------------------------------------------------------------------------------------------------------------------ */

    constructor() {
        this.form = new UntypedFormGroup({
            active: new UntypedFormControl(false),
            default_group: new UntypedFormControl(2),
            tenant_id: new UntypedFormControl(''),
            client_id: new UntypedFormControl(''),
            client_secret: new UntypedFormControl(''),
            redirect_uri: new UntypedFormControl(''),
            authority: new UntypedFormControl('https://login.microsoftonline.com'),
            role_claim_name: new UntypedFormControl('roles'),
            role_mapping: new UntypedFormArray([])
        });
    }

    public ngOnInit(): void {
        // Initialize with empty mapping if none exists
        if (this.roleMappingControl.length === 0) {
            this.addRoleMapping({ entra_role: '', group_id: 2 });
        }
    }

    /* -------------------------------------------------- HELPER METHODS ------------------------------------------------- */

    public addRoleMapping(mapping: { entra_role?: string, group_id?: number } = {}): void {
        const formGroup = new UntypedFormGroup({
            entra_role: new UntypedFormControl(mapping.entra_role || ''),
            group_id: new UntypedFormControl(mapping.group_id || 2)
        });
        this.roleMappingControl.push(formGroup);
    }

    public removeRoleMapping(index: number): void {
        if (this.roleMappingControl.length > 1) {
            this.roleMappingControl.removeAt(index);
        }
    }

    public clearRoleMappings(): void {
        while (this.roleMappingControl.length !== 0) {
            this.roleMappingControl.removeAt(0);
        }
    }

    public getGroupLabel(group: Group): string {
        return group.label ? group.label : group.name;
    }
}
