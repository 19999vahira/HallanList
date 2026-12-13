import { useEffect } from 'react';
import { timesheetPortal } from '../legacy/portals';

export default function TimesheetPage() {
  useEffect(() => {
    document.title = 'Time Clock — Hallan Timesheet';
    timesheetPortal.show();
    timesheetPortal.ensure().catch((err) => console.error(err));
    return () => timesheetPortal.hide();
  }, []);
  return null;
}
