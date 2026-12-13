import { useEffect, useLayoutEffect } from 'react';
import { useNavigate } from 'react-router-dom';

export function useLegacyPortal(portal) {
  const navigate = useNavigate();
  useLayoutEffect(() => {
    portal.setNavigate((path) => navigate(path));
  }, [navigate, portal]);
  useEffect(() => {
    portal.show();
    portal.ensure().catch((err) => console.error(err));
    return () => portal.hide();
  }, [portal]);
}
