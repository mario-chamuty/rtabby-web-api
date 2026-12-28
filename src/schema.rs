// @generated automatically by Diesel CLI.

diesel::table! {
    configs (id) {
        id -> Integer,
        name -> Text,
        user -> Nullable<Text>,
        content -> Text,
        created_at -> Timestamp,
        modified_at -> Timestamp,
        revision -> Integer,
        settings_revision -> Integer,
        flutabby -> Text,
    }
}

diesel::table! {
    users (id) {
        id -> Integer,
        name -> Text,
        user_id -> Text,
        platform -> Text,
        token -> Text,
        created_at -> Timestamp,
        modified_at -> Timestamp,
    }
}

diesel::table! {
    config_history (config_id, kind, revision) {
        config_id -> Integer,
        kind -> Text,
        revision -> Integer,
        content -> Text,
        saved_at -> Timestamp,
    }
}

diesel::table! {
    managed_users (id) {
        id -> Text,
        name -> Text,
        token_hash -> Text,
        token_box -> Nullable<Binary>,
        external_id -> Nullable<Text>,
        username -> Nullable<Text>,
        in_group -> Bool,
        enabled -> Bool,
        created_at -> Timestamp,
    }
}

diesel::allow_tables_to_appear_in_same_query!(configs, users, config_history, managed_users);
