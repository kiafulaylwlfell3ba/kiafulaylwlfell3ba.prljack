#pragma once
#include <string>
void C2Init(bool (*start)(int), void (*stop)(), void (*killav)(), std::wstring (*status)(), void (*poll)());
void C2Poll();
void C2ThreadStart();
void C2Poll();
void C2ThreadStart();