import Redis from "ioredis";

let client: Redis | null = null;

export function getRedis(): Redis {
  if (!client) {
    client = new Redis(process.env.REDIS_URL || "redis://localhost:6379");
  }
  return client;
}

const KEY_PREFIX = "safebase:approval:";
const PENDING_SET = "safebase:approvals:pending";

export interface ApprovalRequest {
  id: string;
  created_at: string;
  expires_at: string;
  status: "pending" | "approved" | "canceled" | "timeout";
  sql: string;
  risk: string;
  query_type: string;
  tables: string[];
  reason: string;
  user_id: string;
  username: string;
  role: string;
  client_addr: string;
  database: string;
  environment: string;
  is_ai_agent: boolean;
  approved_by?: string;
  approved_at?: string;
}

export async function getPendingApprovals(): Promise<ApprovalRequest[]> {
  const redis = getRedis();
  const ids = await redis.smembers(PENDING_SET);

  const requests: ApprovalRequest[] = [];
  for (const id of ids) {
    const data = await redis.get(KEY_PREFIX + id);
    if (!data) continue;
    const req: ApprovalRequest = JSON.parse(data);
    if (req.status === "pending" && new Date(req.expires_at) > new Date()) {
      requests.push(req);
    }
  }

  return requests.sort(
    (a, b) =>
      new Date(b.created_at).getTime() - new Date(a.created_at).getTime()
  );
}

export async function approveRequest(
  id: string,
  approverID: string
): Promise<void> {
  const redis = getRedis();
  const resultKey = KEY_PREFIX + id + ":result";

  const data = await redis.get(KEY_PREFIX + id);
  if (data) {
    const req: ApprovalRequest = JSON.parse(data);
    req.status = "approved";
    req.approved_by = approverID;
    req.approved_at = new Date().toISOString();
    await redis.set(KEY_PREFIX + id, JSON.stringify(req), "EX", 600);
  }

  await redis.set(resultKey, "approved", "EX", 300);
  await redis.srem(PENDING_SET, id);
}

export async function cancelRequest(id: string): Promise<void> {
  const redis = getRedis();
  const resultKey = KEY_PREFIX + id + ":result";

  const data = await redis.get(KEY_PREFIX + id);
  if (data) {
    const req: ApprovalRequest = JSON.parse(data);
    req.status = "canceled";
    await redis.set(KEY_PREFIX + id, JSON.stringify(req), "EX", 600);
  }

  await redis.set(resultKey, "canceled", "EX", 300);
  await redis.srem(PENDING_SET, id);
}
