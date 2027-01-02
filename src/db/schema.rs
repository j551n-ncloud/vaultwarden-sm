table! {
    attachments (id) {
        id -> Text,
        cipher_uuid -> Text,
        file_name -> Text,
        file_size -> BigInt,
        akey -> Nullable<Text>,
    }
}

table! {
    ciphers (uuid) {
        uuid -> Text,
        created_at -> Timestamp,
        updated_at -> Timestamp,
        user_uuid -> Nullable<Text>,
        organization_uuid -> Nullable<Text>,
        key -> Nullable<Text>,
        atype -> Integer,
        name -> Text,
        notes -> Nullable<Text>,
        fields -> Nullable<Text>,
        data -> Text,
        password_history -> Nullable<Text>,
        deleted_at -> Nullable<Timestamp>,
        reprompt -> Nullable<Integer>,
    }
}

table! {
    ciphers_collections (cipher_uuid, collection_uuid) {
        cipher_uuid -> Text,
        collection_uuid -> Text,
    }
}

table! {
    collections (uuid) {
        uuid -> Text,
        org_uuid -> Text,
        name -> Text,
        external_id -> Nullable<Text>,
        default_user_uuid -> Nullable<Text>,
        default_user_collection_email -> Nullable<Text>,
    }
}

table! {
    devices (uuid, user_uuid) {
        uuid -> Text,
        created_at -> Timestamp,
        updated_at -> Timestamp,
        user_uuid -> Text,
        name -> Text,
        atype -> Integer,
        push_uuid -> Nullable<Text>,
        push_token -> Nullable<Text>,
        refresh_token -> Text,
        twofactor_remember -> Nullable<Text>,
        encrypted_private_key -> Nullable<Text>,
        encrypted_public_key -> Nullable<Text>,
        encrypted_user_key -> Nullable<Text>,
    }
}

table! {
    event (uuid) {
        uuid -> Text,
        event_type -> Integer,
        user_uuid -> Nullable<Text>,
        org_uuid -> Nullable<Text>,
        cipher_uuid -> Nullable<Text>,
        collection_uuid -> Nullable<Text>,
        group_uuid -> Nullable<Text>,
        org_user_uuid -> Nullable<Text>,
        act_user_uuid -> Nullable<Text>,
        device_type -> Nullable<Integer>,
        ip_address -> Nullable<Text>,
        event_date -> Timestamp,
        policy_uuid -> Nullable<Text>,
        provider_uuid -> Nullable<Text>,
        provider_user_uuid -> Nullable<Text>,
        provider_org_uuid -> Nullable<Text>,
        send_uuid -> Nullable<Text>,
        secret_uuid -> Nullable<Text>,
        project_uuid -> Nullable<Text>,
        service_account_uuid -> Nullable<Text>,
    }
}

table! {
    favorites (user_uuid, cipher_uuid) {
        user_uuid -> Text,
        cipher_uuid -> Text,
    }
}

table! {
    folders (uuid) {
        uuid -> Text,
        created_at -> Timestamp,
        updated_at -> Timestamp,
        user_uuid -> Text,
        name -> Text,
    }
}

table! {
    folders_ciphers (cipher_uuid, folder_uuid) {
        cipher_uuid -> Text,
        folder_uuid -> Text,
    }
}

table! {
    invitations (email) {
        email -> Text,
    }
}

table! {
    org_policies (uuid) {
        uuid -> Text,
        org_uuid -> Text,
        atype -> Integer,
        enabled -> Bool,
        data -> Text,
        revision_date -> Timestamp,
    }
}

table! {
    organizations (uuid) {
        uuid -> Text,
        name -> Text,
        billing_email -> Text,
        private_key -> Nullable<Text>,
        public_key -> Nullable<Text>,
        key_id -> Nullable<Text>,
    }
}

table! {
    sends (uuid) {
        uuid -> Text,
        user_uuid -> Text,
        name -> Text,
        notes -> Nullable<Text>,
        atype -> Integer,
        auth_type -> Integer,
        data -> Text,
        akey -> Text,
        password_hash -> Nullable<Binary>,
        password_salt -> Nullable<Binary>,
        password_iter -> Nullable<Integer>,
        max_access_count -> Nullable<Integer>,
        access_count -> Integer,
        emails -> Nullable<Text>,
        creation_date -> Timestamp,
        revision_date -> Timestamp,
        expiration_date -> Nullable<Timestamp>,
        deletion_date -> Timestamp,
        disabled -> Bool,
        hide_email -> Bool,
    }
}

table! {
    sends_otp (send_uuid, email) {
        send_uuid -> Text,
        email -> Text,
        code -> Text,
        creation_date -> Timestamp,
        revision_date -> Timestamp,
        expiration_date -> Timestamp,
    }
}

table! {
    twofactor (uuid) {
        uuid -> Text,
        user_uuid -> Text,
        atype -> Integer,
        enabled -> Bool,
        data -> Text,
        last_used -> BigInt,
    }
}

table! {
    twofactor_incomplete (user_uuid, device_uuid) {
        user_uuid -> Text,
        device_uuid -> Text,
        device_name -> Text,
        device_type -> Integer,
        login_time -> Timestamp,
        ip_address -> Text,
    }
}

table! {
    twofactor_duo_ctx (state) {
        state -> Text,
        user_email -> Text,
        nonce -> Text,
        exp -> BigInt,
    }
}

table! {
    users (uuid) {
        uuid -> Text,
        enabled -> Bool,
        created_at -> Timestamp,
        updated_at -> Timestamp,
        verified_at -> Nullable<Timestamp>,
        last_verifying_at -> Nullable<Timestamp>,
        login_verify_count -> Integer,
        email -> Text,
        email_new -> Nullable<Text>,
        email_new_token -> Nullable<Text>,
        name -> Text,
        password_hash -> Binary,
        salt -> Binary,
        password_iterations -> Integer,
        password_hint -> Nullable<Text>,
        akey -> Text,
        private_key -> Nullable<Text>,
        public_key -> Nullable<Text>,
        totp_secret -> Nullable<Text>,
        totp_recover -> Nullable<Text>,
        security_stamp -> Text,
        stamp_exception -> Nullable<Text>,
        equivalent_domains -> Text,
        excluded_globals -> Text,
        client_kdf_type -> Integer,
        client_kdf_iter -> Integer,
        client_kdf_memory -> Nullable<Integer>,
        client_kdf_parallelism -> Nullable<Integer>,
        api_key -> Nullable<Text>,
        avatar_color -> Nullable<Text>,
        external_id -> Nullable<Text>,
        key_id -> Nullable<Text>,
        signed_public_key -> Nullable<Text>,
        security_state -> Nullable<Text>,
        security_version -> Nullable<Integer>,
        v2_upgrade_token -> Nullable<Text>,
    }
}

table! {
    user_signature_key_pairs (uuid) {
        uuid -> Text,
        user_uuid -> Text,
        signature_algorithm -> Integer,
        signing_key -> Text,
        verifying_key -> Text,
        created_at -> Timestamp,
        updated_at -> Timestamp,
    }
}

table! {
    users_collections (user_uuid, collection_uuid) {
        user_uuid -> Text,
        collection_uuid -> Text,
        read_only -> Bool,
        hide_passwords -> Bool,
        manage -> Bool,
    }
}

table! {
    users_organizations (uuid) {
        uuid -> Text,
        user_uuid -> Text,
        org_uuid -> Text,
        invited_by_email -> Nullable<Text>,
        access_all -> Bool,
        akey -> Text,
        status -> Integer,
        atype -> Integer,
        reset_password_key -> Nullable<Text>,
        external_id -> Nullable<Text>,
        manage_users -> Bool,
        manage_groups -> Bool,
        manage_policies -> Bool,
        create_new_collections -> Bool,
        edit_any_collection -> Bool,
        delete_any_collection -> Bool,
        access_event_logs -> Bool,
        access_import_export -> Bool,
        access_reports -> Bool,
        manage_reset_password -> Bool,
        v2_upgrade_token -> Nullable<Text>,
    }
}

table! {
    organization_api_key (uuid, org_uuid) {
        uuid -> Text,
        org_uuid -> Text,
        atype -> Integer,
        api_key -> Text,
        revision_date -> Timestamp,
    }
}

table! {
    sso_auth (state) {
        state -> Text,
        client_challenge -> Text,
        nonce -> Text,
        redirect_uri -> Text,
        code_response -> Nullable<Text>,
        code_response_error -> Nullable<Text>,
        auth_response -> Nullable<Text>,
        created_at -> Timestamp,
        updated_at -> Timestamp,
        binding_hash -> Nullable<Text>,
    }
}

table! {
    sso_users (user_uuid) {
        user_uuid -> Text,
        identifier -> Text,
    }
}

table! {
    emergency_access (uuid) {
        uuid -> Text,
        grantor_uuid -> Text,
        grantee_uuid -> Nullable<Text>,
        email -> Nullable<Text>,
        key_encrypted -> Nullable<Text>,
        atype -> Integer,
        status -> Integer,
        wait_time_days -> Integer,
        recovery_initiated_at -> Nullable<Timestamp>,
        last_notification_at -> Nullable<Timestamp>,
        updated_at -> Timestamp,
        created_at -> Timestamp,
    }
}

table! {
    groups (uuid) {
        uuid -> Text,
        organizations_uuid -> Text,
        name -> Text,
        access_all -> Bool,
        external_id -> Nullable<Text>,
        creation_date -> Timestamp,
        revision_date -> Timestamp,
    }
}

table! {
    groups_users (groups_uuid, users_organizations_uuid) {
        groups_uuid -> Text,
        users_organizations_uuid -> Text,
    }
}

table! {
    collections_groups (collections_uuid, groups_uuid) {
        collections_uuid -> Text,
        groups_uuid -> Text,
        read_only -> Bool,
        hide_passwords -> Bool,
        manage -> Bool,
    }
}

table! {
    auth_requests  (uuid) {
        uuid -> Text,
        user_uuid -> Text,
        organization_uuid -> Nullable<Text>,
        request_device_identifier -> Text,
        device_type -> Integer,
        request_ip -> Text,
        response_device_id -> Nullable<Text>,
        access_code -> Text,
        public_key -> Text,
        enc_key -> Nullable<Text>,
        master_password_hash -> Nullable<Text>,
        approved -> Nullable<Bool>,
        creation_date -> Timestamp,
        response_date -> Nullable<Timestamp>,
        authentication_date -> Nullable<Timestamp>,
    }
}

table! {
    archives (user_uuid, cipher_uuid) {
        user_uuid -> Text,
        cipher_uuid -> Text,
        archived_at -> Timestamp,
    }
}

table! {
    webauthn_credentials (uuid) {
        uuid -> Text,
        user_uuid -> Text,
        name -> Text,
        credential_id -> Text,
        credential -> Text,
        supports_prf -> Bool,
        encrypted_user_key -> Nullable<Text>,
        encrypted_public_key -> Nullable<Text>,
        encrypted_private_key -> Nullable<Text>,
        last_challenge_issued_at -> Nullable<BigInt>,
        created_at -> Timestamp,
        updated_at -> Timestamp,
    }
}

table! {
    sm_member_access (membership_uuid) {
        membership_uuid -> Text,
        org_uuid -> Text,
        allowed -> Bool,
    }
}

table! {
    sm_organizations (org_uuid) {
        org_uuid -> Text,
        enabled -> Bool,
        changed_at -> Timestamp,
        changed_by_member_uuid -> Nullable<Text>,
    }
}

table! {
    sm_projects (uuid) {
        uuid -> Text,
        org_uuid -> Text,
        name -> Text,
        created_at -> Timestamp,
        updated_at -> Timestamp,
    }
}

table! {
    sm_secrets (uuid) {
        uuid -> Text,
        org_uuid -> Text,
        project_uuid -> Nullable<Text>,
        key -> Text,
        value -> Text,
        note -> Text,
        created_at -> Timestamp,
        updated_at -> Timestamp,
        deleted_at -> Nullable<Timestamp>,
        from_vault -> Bool,
        expiry_date -> Nullable<Text>,
    }
}

table! {
    sm_secret_links (secret_uuid) {
        secret_uuid -> Text,
        cipher_uuid -> Text,
        field -> Text,
        field_name -> Nullable<Text>,
        kept_different -> Bool,
        known_updated_at -> Timestamp,
        known_password_date -> Nullable<Timestamp>,
        secret_changed_at -> Nullable<Timestamp>,
        secret_changed_by_service_account_uuid -> Nullable<Text>,
        secret_changed_by_member_uuid -> Nullable<Text>,
        owner_member_uuid -> Nullable<Text>,
    }
}

table! {
    sm_personal_links (secret_uuid) {
        secret_uuid -> Text,
        cipher_uuid -> Text,
        user_uuid -> Text,
        member_uuid -> Nullable<Text>,
    }
}

table! {
    sm_secret_versions (uuid) {
        uuid -> Text,
        secret_uuid -> Text,
        value -> Text,
        version_date -> Timestamp,
        editor_service_account_uuid -> Nullable<Text>,
        editor_member_uuid -> Nullable<Text>,
        from_vault -> Bool,
        expiry_date -> Nullable<Text>,
    }
}

table! {
    sm_service_accounts (uuid) {
        uuid -> Text,
        org_uuid -> Text,
        name -> Text,
        created_at -> Timestamp,
        updated_at -> Timestamp,
        may_change_vault -> Bool,
    }
}

table! {
    sm_access_policies (service_account_uuid, project_uuid) {
        service_account_uuid -> Text,
        project_uuid -> Text,
        can_write -> Bool,
    }
}

table! {
    sm_user_access_policies (member_uuid, project_uuid) {
        member_uuid -> Text,
        project_uuid -> Text,
        can_write -> Bool,
    }
}

table! {
    sm_group_access_policies (group_uuid, project_uuid) {
        group_uuid -> Text,
        project_uuid -> Text,
        can_write -> Bool,
    }
}

table! {
    sm_access_tokens (uuid) {
        uuid -> Text,
        service_account_uuid -> Text,
        name -> Text,
        client_secret_hash -> Text,
        encrypted_payload -> Text,
        key -> Text,
        expires_at -> Nullable<Timestamp>,
        created_at -> Timestamp,
    }
}

joinable!(archives -> users (user_uuid));
joinable!(archives -> ciphers (cipher_uuid));
joinable!(attachments -> ciphers (cipher_uuid));
joinable!(ciphers -> organizations (organization_uuid));
joinable!(ciphers -> users (user_uuid));
joinable!(ciphers_collections -> ciphers (cipher_uuid));
joinable!(ciphers_collections -> collections (collection_uuid));
joinable!(collections -> organizations (org_uuid));
joinable!(devices -> users (user_uuid));
joinable!(folders -> users (user_uuid));
joinable!(folders_ciphers -> ciphers (cipher_uuid));
joinable!(folders_ciphers -> folders (folder_uuid));
joinable!(org_policies -> organizations (org_uuid));
joinable!(sends -> users (user_uuid));
joinable!(sends_otp -> sends (send_uuid));
joinable!(twofactor -> users (user_uuid));
joinable!(users_collections -> collections (collection_uuid));
joinable!(users_collections -> users (user_uuid));
joinable!(users_organizations -> organizations (org_uuid));
joinable!(users_organizations -> users (user_uuid));
joinable!(users_organizations -> ciphers (org_uuid));
joinable!(organization_api_key -> organizations (org_uuid));
joinable!(emergency_access -> users (grantor_uuid));
joinable!(groups -> organizations (organizations_uuid));
joinable!(groups_users -> users_organizations (users_organizations_uuid));
joinable!(groups_users -> groups (groups_uuid));
joinable!(collections_groups -> collections (collections_uuid));
joinable!(collections_groups -> groups (groups_uuid));
joinable!(event -> users_organizations (uuid));
joinable!(auth_requests -> users (user_uuid));
joinable!(sso_users -> users (user_uuid));
joinable!(user_signature_key_pairs -> users (user_uuid));
joinable!(webauthn_credentials -> users (user_uuid));

allow_tables_to_appear_in_same_query!(
    archives,
    attachments,
    ciphers,
    ciphers_collections,
    collections,
    devices,
    folders,
    folders_ciphers,
    invitations,
    org_policies,
    organizations,
    sends,
    sends_otp,
    sso_users,
    twofactor,
    users,
    users_collections,
    users_organizations,
    organization_api_key,
    emergency_access,
    groups,
    groups_users,
    collections_groups,
    event,
    auth_requests,
    user_signature_key_pairs,
    webauthn_credentials,
    sm_organizations,
    sm_projects,
    sm_secrets,
    sm_secret_links,
    sm_personal_links,
    sm_secret_versions,
    sm_service_accounts,
    sm_access_policies,
    sm_access_tokens,
    sm_user_access_policies,
    sm_group_access_policies,
    sm_member_access,
);
