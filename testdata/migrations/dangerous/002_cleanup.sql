UPDATE users SET age = 0 WHERE age IS NULL;
-- oops: no WHERE
DELETE FROM sessions;
