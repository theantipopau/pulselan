import type { ReactNode } from 'react';
import { Sidebar } from './Sidebar';
import { TopBar } from './TopBar';

interface AppShellProps {
  content: ReactNode;
}

export function AppShell({ content }: AppShellProps) {
  return (
    <div className="min-h-screen px-3 py-4 sm:px-4 sm:py-6 lg:px-6">
      <div className="mx-auto grid max-w-[1680px] gap-4 sm:gap-6 lg:grid-cols-[280px_minmax(0,1fr)]">
        <Sidebar />
        <main className="space-y-4 sm:space-y-6">
          <TopBar />
          {content}
        </main>
      </div>
    </div>
  );
}
