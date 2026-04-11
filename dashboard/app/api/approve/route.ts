import { NextRequest, NextResponse } from "next/server";
import { approveRequest } from "@/lib/redis";

export async function POST(req: NextRequest) {
  try {
    const { id, approver_id } = await req.json();
    if (!id) {
      return NextResponse.json({ error: "id is required" }, { status: 400 });
    }
    await approveRequest(id, approver_id || "dashboard-user");
    return NextResponse.json({ ok: true });
  } catch (err) {
    return NextResponse.json({ error: "Failed to approve" }, { status: 500 });
  }
}
