import {
  Camera,
  Gamepad2,
  HardDrive,
  Lightbulb,
  MonitorSmartphone,
  Printer,
  Router,
  Server,
  Smartphone,
  Speaker,
  Tv,
  Wifi,
  Laptop,
  ScanSearch,
} from 'lucide-react';
import type { DeviceClass } from '../../types/domain';

const iconMap: Record<DeviceClass, typeof Router> = {
  router: Router,
  switch: Server,
  'wifi-access-point': Wifi,
  pc: MonitorSmartphone,
  laptop: Laptop,
  phone: Smartphone,
  tablet: MonitorSmartphone,
  tv: Tv,
  'streaming-device': Tv,
  'game-console': Gamepad2,
  printer: Printer,
  camera: Camera,
  'smart-home': Lightbulb,
  'nas-server': HardDrive,
  speaker: Speaker,
  'iot-bulb': Lightbulb,
  unknown: ScanSearch,
};

interface DeviceTypeIconProps {
  type: DeviceClass;
}

export function DeviceTypeIcon({ type }: DeviceTypeIconProps) {
  const Icon = iconMap[type];
  return <Icon className="h-4 w-4" />;
}
