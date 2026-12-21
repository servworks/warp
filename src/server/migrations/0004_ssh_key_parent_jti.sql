ALTER TABLE "user_ssh_keys" ADD COLUMN "parent_jti" TEXT;
ALTER TABLE "user_ssh_keys" ADD COLUMN "expires_at" INTEGER;
CREATE INDEX IF NOT EXISTS "user_ssh_keys_by_parent_jti_idx" ON "user_ssh_keys" ("parent_jti");
