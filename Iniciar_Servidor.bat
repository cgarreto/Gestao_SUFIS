@echo off
title Dashboard Gerencial CREA-MA 2027 (localhost:3000)
cd /d "%~dp0"
if not exist "config\auth.json" (
  echo [AVISO] Arquivo config\auth.json nao encontrado. Executando configuracao inicial...
  node setup_user.js
)
echo Iniciando servidor local em http://localhost:3000 ...
start "" "http://localhost:3000"
node server.js
pause
