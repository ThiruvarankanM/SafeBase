import { NextRequest, NextResponse } from "next/server";
import { cancelRequest } from "@/lib/redis";

export async function POST(req: NextRequest) {
  try {
    const { id } = await req.json();
    if (!id) {
      return NextResponse.json({ error: "id is required" }, { status: 400 });
    }
    await cancelRequest(id);
    return NextResponse.json({ ok: true });
  } catch (err) {
    return NextResponse.json({ error: "Failed to cancel" }, { status: 500 });
  }
}
