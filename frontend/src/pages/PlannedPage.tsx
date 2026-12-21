import { Construction } from "lucide-react";
import { Link } from "react-router-dom";
import { PageHeader } from "@/components/common";
import { Card } from "@/components/ui/card";

/** Honest placeholder for features whose backend is not implemented yet. */
export default function PlannedPage({ title, description, phase }: { title: string; description: string; phase: string }) {
  return (
    <div className="fade-up">
      <PageHeader title={title} description={description} />
      <Card className="flex flex-col items-center gap-3 p-12 text-center">
        <Construction className="size-10 text-risk-suspicious" aria-hidden />
        <p className="text-lg font-semibold text-ink">Not available yet</p>
        <p className="max-w-lg text-sm text-ink-2">
          This feature is scheduled for {phase} of development and is not functional yet. You can already scan files on the{" "}
          <Link to="/scan" className="text-accent">
            Scanner
          </Link>{" "}
          page.
        </p>
      </Card>
    </div>
  );
}
