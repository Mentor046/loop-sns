'use strict';
const { migrate, pool } = require('./db');

migrate()
  .then(() => {
    console.log('migrations applied');
    return pool.end();
  })
  .catch((err) => {
    console.error('migration failed', err);
    process.exit(1);
  });
