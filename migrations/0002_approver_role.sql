-- Add a dedicated account type that can only confirm another user's pending pass.
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users
  ADD CONSTRAINT users_role_check
  CHECK (role IN ('admin', 'operator', 'approver'));
