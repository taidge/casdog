CREATE INDEX users_listing ON users (created_at DESC, id DESC) WHERE NOT is_deleted;
CREATE INDEX syncers_listing ON syncers (created_at DESC, id DESC);
