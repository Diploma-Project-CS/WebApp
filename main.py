from fastapi import FastAPI, Query
from pydantic import BaseModel
from typing import Annotated

class Book(BaseModel):
    name: str
    description: str | None = None
    price: float
    tax: float | None = None



app = FastAPI()

fake_items_db = [{"item_name": "Foo"}, {"item_name": "Bar"}, {"item_name": "Baz"}]

dict={"1": "one", "2": "two", "3": "three", "4": "four", "5": "five"}

@app.put("/books/{book_id}")
async def update_item(book_id: int, book: Book):
    return {"book_id": book_id, **book.model_dump()}

@app.post("/books/")
async def create_item(book: Book):
    book_dict = book.model_dump()
    if book.tax is not None:
        price_with_tax = book.price + book.tax
        book_dict.update({"price_with_tax": price_with_tax})
    return book_dict

@app.get("/")
async def root():
    return {"message": "Hello World", "dict": dict}

@app.get("/things/{thing_id}")
async def read_thing(thing_id: int):
    return {"thing_id": thing_id}

@app.get("/items/{item_id}")
async def read_item(item_id: str, q: str | None = None, short: bool = False):
    item = {"item_id": item_id}
    if q:
        item.update({"q": q})
    if not short:
        item.update(
            {"description": "This is an amazing item that has a long description"}
        )
    return item

@app.get("/egg/{egg_id}")
async def read_egg(egg_id: str, needy: str):
    egg = {"egg_id": egg_id, "needy": needy}
    return egg

@app.get("/users/{user_id}/items/{item_id}")
async def read_user_item(
    user_id: int, item_id: str, q: str | None = None, short: bool = False
):
    item = {"item_id": item_id, "owner_id": user_id}
    if q:
        item.update({"q": q})
    if not short:
        item.update(
            {"description": "This is an amazing item that has a long description"}
        )
    return item

@app.get("/users/me")
async def read_user_me():
    return {"user_id": "the current user"}

@app.get("/users/{user_id}")
async def read_user(user_id: str):
    return {"user_id": user_id}

@app.get("/items/")
async def read_item(skip: int = 0, limit: int = 10):
    return fake_items_db[skip : skip + limit]

@app.get("/foods/")
async def read_foods(q: Annotated[str | None, Query(min_length=5, max_length=50)] = None):
    results = {"foods": [{"food_id": "Foo"}, {"food_id": "Bar"}]}
    if q:
        results.update({"q": q})
    return results