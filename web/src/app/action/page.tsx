import type { Metadata } from "next";
import { Suspense } from "react";

import { ActionView } from "@/components/action-view";
import { Skeleton } from "@/components/ui/states";

export const metadata: Metadata = { title: "Action" };

export default function ActionPage() {
  return (
    <Suspense fallback={<Skeleton className="h-96 w-full" />}>
      <ActionView />
    </Suspense>
  );
}
