package approval

import "testing"

func TestRedisFromEnv(t *testing.T) {
	t.Setenv("REDIS_URL", "redis://redis:6380/2")
	rdb, err := RedisFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if got := rdb.Options().Addr; got != "redis:6380" {
		t.Fatalf("addr = %q", got)
	}
	if got := rdb.Options().DB; got != 2 {
		t.Fatalf("db = %d", got)
	}

	t.Setenv("REDIS_URL", "")
	rdb, _ = RedisFromEnv()
	if got := rdb.Options().Addr; got != "localhost:6379" {
		t.Fatalf("default addr = %q", got)
	}

	t.Setenv("REDIS_URL", "not a url")
	if _, err := RedisFromEnv(); err == nil {
		t.Fatal("want error for bad url")
	}
}
