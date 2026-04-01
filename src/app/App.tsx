import { useMemo } from 'react';
import { useDashboardData } from '../hooks/use-dashboard-data';
import { AppShell } from '../components/layout/AppShell';
import { OverviewPage } from '../pages/OverviewPage';
import { DevicesPage } from '../pages/DevicesPage';
import { TopologyPage } from '../pages/TopologyPage';
import { VulnerabilitiesPage } from '../pages/VulnerabilitiesPage';
import { ScanHistoryPage } from '../pages/ScanHistoryPage';
import { PlaceholderPage } from '../pages/PlaceholderPage';

export function App() {
  const store = useDashboardData();

  const content = useMemo(() => {
    if (store.isLoading) {
      return <PlaceholderPage title="Loading PulseLAN" description="Building a local snapshot of your network inventory, throughput, and alerts." />;
    }

    if (store.error || !store.bootstrap) {
      return <PlaceholderPage title="PulseLAN could not initialize" description={store.error ?? 'The backend did not return a usable snapshot.'} />;
    }

    switch (store.page) {
      case 'overview':
        return <OverviewPage bootstrap={store.bootstrap} />;
      case 'devices':
        return <DevicesPage bootstrap={store.bootstrap} />;
      case 'traffic':
        return <PlaceholderPage title="Traffic analytics" description="Stage 3 will expand this into deep top talkers, connection breakdowns, and rolling history derived from passive metadata capture." />;
      case 'topology':
        return <TopologyPage bootstrap={store.bootstrap} />;
      case 'vulnerabilities':
        return <VulnerabilitiesPage bootstrap={store.bootstrap} />;
      case 'speed-tests':
        return <PlaceholderPage title="Speed tests" description="Host-based speed tests, historical comparisons, and capacity-aware optimisation guidance are scaffolded for the next stage." />;
      case 'alerts':
        return <PlaceholderPage title="Alert centre" description="Alert history, severity triage, and acknowledgement flows are wired into the data model and ready for expansion." />;
      case 'history':
        return <ScanHistoryPage />;
      case 'settings':
        return <PlaceholderPage title="Settings and capture permissions" description="Interface selection, Npcap guidance, retention policy, and router integrations are represented in the backend bootstrap and settings cards." />;
      default:
        return null;
    }
  }, [store.bootstrap, store.error, store.isLoading, store.page]);

  return <AppShell content={content} />;
}
