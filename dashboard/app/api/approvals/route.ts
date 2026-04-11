import { NextResponse } from "next/server";
import { getPendingApprovals } from "@/lib/redis";

export const dynamic = "force-dynamic";

export async function GET() {
  try {
    const approvals = await getPendingApprovals();
    return NextResponse.json({ approvals });
  } catch (err) {
    return NextResponse.json({ error: "Failed to fetch approvals" }, { status: 500 });
  }
}
