CC = gcc
CFLAGS = -Wall
LIBS = -lssl -lcrypto
TARGET = server_1541
SRC = server_1541.c

all: $(TARGET)

$(TARGET) : $(SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC) $(LIBS)

clean:
	rm -f $(TARGET)
