  struct mode_umask4 {
    mode4  mu_mode;
    mode4  mu_umask;
  };

  %/*
  % * New For UMASK
  % */
  const FATTR4_MODE_UMASK         = 81;
